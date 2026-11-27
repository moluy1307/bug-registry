import hashlib
import json
import unittest
from datetime import datetime, timezone

from gitlab import Held, MergeIndex, Normalizer, delivery_id, envelope, gitlab_time
from apply import apply_payload, inbox_processor
from buzz_callback import Conflict, Poster, post_key

GP = 42
SHA_FIX = 'a' * 40
SHA_REVERT = 'b' * 40
SHA_REAPPLY = 'c' * 40


def mr_hook(iid, state, **attrs):
    base = {'iid': iid, 'state': state, 'updated_at': '2026-11-20 10:05:00 UTC', 'url': 'https://gitlab.invalid/p/-/merge_requests/%d' % iid}
    base.update(attrs)
    return {'object_kind': 'merge_request', 'project': {'id': GP}, 'object_attributes': base}


class Api:
    def __init__(self, mrs=None, commits=None, fail=False):
        self.mrs, self.commits, self.fail, self.calls = mrs or {}, commits or {}, fail, []

    def merge_request(self, gp, mr_id):
        self.calls.append(('mr', gp, mr_id))
        if self.fail: raise TimeoutError('down')
        return self.mrs[mr_id]

    def merge_request_commits(self, gp, mr_id):
        if self.fail: raise TimeoutError('down')
        return self.commits.get(mr_id, [])


class GitLabTests(unittest.TestCase):
    def test_delivery_id_is_sha256_of_compact_array(self):
        expected = hashlib.sha256(json.dumps(['gitlab', 'deployment', '42', '7', 'deployed', 'success'], separators=(',', ':')).encode()).hexdigest()
        self.assertEqual(delivery_id('deployment', '42', '7', 'deployed', 'success'), expected)

    def test_times_normalize_to_whole_utc_seconds(self):
        self.assertEqual(gitlab_time('2026-11-20 10:00:00 UTC'), '2026-11-20T10:00:00Z')
        self.assertEqual(gitlab_time('2026-11-20T10:00:00.987Z'), '2026-11-20T10:00:00Z')
        self.assertEqual(gitlab_time('2026-11-20 17:00:00 +0700'), '2026-11-20T10:00:00Z')
        with self.assertRaises(ValueError): gitlab_time('2026-11-20 10:00:00')

    def test_merged_event_time_is_merged_at_not_updated_at(self):
        out = Normalizer().handle(mr_hook(5, 'merged', merge_commit_sha=SHA_FIX, merged_at='2026-11-20T09:00:00.120Z'))
        (did, payload), = out['deliveries']
        self.assertEqual(payload['event_time'], '2026-11-20T09:00:00Z')
        self.assertEqual(did, delivery_id('merge_request', '42', '5', 'merged', SHA_FIX))

    def test_merged_at_read_from_api_when_hook_lacks_it_and_held_when_unknown(self):
        api = Api({'5': {'merged_at': '2026-11-20T09:00:00Z'}})
        payload = Normalizer(api=api).handle(mr_hook(5, 'merged', merge_commit_sha=SHA_FIX))['deliveries'][0][1]
        self.assertEqual(payload['event_time'], '2026-11-20T09:00:00Z')
        with self.assertRaises(Held): Normalizer(api=Api(fail=True)).handle(mr_hook(5, 'merged', merge_commit_sha=SHA_FIX))
        with self.assertRaises(Held): Normalizer().handle(mr_hook(5, 'merged', merge_commit_sha=SHA_FIX))

    def test_redelivery_gives_same_id_and_body(self):
        hook = mr_hook(5, 'merged', merge_commit_sha=SHA_FIX, merged_at='2026-11-20 09:00:00 UTC')
        a = Normalizer().handle(hook)['deliveries']; b = Normalizer().handle(json.loads(json.dumps(hook)))['deliveries']
        self.assertEqual(a, b)
        self.assertEqual(envelope('t', 'p', a[0][1]), envelope('t', 'p', b[0][1]))

    def test_opened_closed_reopened_have_distinct_ids(self):
        n = Normalizer()
        ids = [n.handle(mr_hook(6, 'opened', action='open', created_at='2026-11-20 08:00:00 UTC'))['deliveries'][0][0],
               n.handle(mr_hook(6, 'closed', closed_at='2026-11-20 08:30:00 UTC'))['deliveries'][0][0],
               n.handle(mr_hook(6, 'opened', action='reopen', updated_at='2026-11-20 08:40:00 UTC'))['deliveries'][0][0]]
        self.assertEqual(len(set(ids)), 3)
        self.assertEqual(n.handle(mr_hook(6, 'weird'))['deliveries'][0][1]['state'], 'unknown')

    def test_closed_after_merge_is_not_emitted(self):
        n = Normalizer()
        n.handle(mr_hook(5, 'merged', merge_commit_sha=SHA_FIX, merged_at='2026-11-20 09:00:00 UTC'))
        self.assertEqual(n.handle(mr_hook(5, 'closed', merge_commit_sha=SHA_FIX))['deliveries'], [])

    def test_first_reverted_carries_merged_at_and_revert_commit_once(self):
        index = MergeIndex(); n = Normalizer(index)
        n.handle(mr_hook(5, 'merged', merge_commit_sha=SHA_FIX, merged_at='2026-11-20 09:00:00 UTC'))
        revert = mr_hook(7, 'merged', merge_commit_sha=SHA_REVERT, merged_at='2026-11-21 09:00:00 UTC',
                         commits=[{'id': 'd' * 40, 'message': 'Revert "fix"\n\nThis reverts commit %s.' % SHA_FIX[:12]}])
        out = n.handle(revert)
        reverted = [p for _, p in out['deliveries'] if p['state'] == 'reverted']
        self.assertEqual(len(reverted), 1)
        r = reverted[0]
        self.assertEqual((r['mr_id'], r['merge_commit'], r['revert_commit'], r['merged_at'], r['event_time']),
                         ('5', SHA_FIX, SHA_REVERT, '2026-11-20T09:00:00Z', '2026-11-21T09:00:00Z'))
        self.assertEqual(out['deliveries'][1][0], delivery_id('merge_request', '42', '5', 'reverted', SHA_FIX))
        # A redelivery of the revert MR and the original merge hook emit no second reverted.
        n.handle(mr_hook(5, 'merged', merge_commit_sha=SHA_FIX, merged_at='2026-11-20 09:00:00 UTC'))
        again = n.handle(revert)
        self.assertEqual([p['state'] for _, p in again['deliveries']], ['merged', 'reverted'])
        self.assertEqual(out['deliveries'][1], again['deliveries'][1])

    def test_revert_of_revert_reports_supersession_and_never_puts_it_in_a_payload(self):
        n = Normalizer()
        n.handle(mr_hook(5, 'merged', merge_commit_sha=SHA_FIX, merged_at='2026-11-20 09:00:00 UTC'))
        n.handle(mr_hook(7, 'merged', merge_commit_sha=SHA_REVERT, merged_at='2026-11-21 09:00:00 UTC',
                         commits=[{'id': 'd' * 40, 'message': 'This reverts commit %s.' % SHA_FIX}]))
        out = n.handle(mr_hook(9, 'merged', merge_commit_sha=SHA_REAPPLY, merged_at='2026-11-22 09:00:00 UTC',
                               commits=[{'id': 'e' * 40, 'message': 'Reapply\n\nThis reverts commit %s.' % SHA_REVERT}]))
        self.assertEqual(out['supersessions'], [{'gitlab_project_id': '42', 'mr_id': '5', 'superseded_by': '9',
                                                 'evidence_commit': 'e' * 40, 'reverted_revert_commit': SHA_REVERT}])
        states = sorted((p['mr_id'], p['state']) for _, p in out['deliveries'])
        self.assertEqual(states, [('7', 'reverted'), ('9', 'merged')])
        for _, p in out['deliveries']:
            self.assertNotIn('superseded_by', p)
        with self.assertRaises(ValueError): envelope('t', 'p', dict(out['deliveries'][0][1], superseded_by='9'))

    def test_revert_before_merge_and_lost_delivery_replayed(self):
        n = Normalizer()
        revert = mr_hook(7, 'merged', merge_commit_sha=SHA_REVERT, merged_at='2026-11-21T09:00:00Z',
                         commits=[{'id': 'd' * 40, 'message': 'This reverts commit ' + SHA_FIX}])
        fix = mr_hook(5, 'merged', merge_commit_sha=SHA_FIX, merged_at='2026-11-20T09:00:00Z', commits=[])
        self.assertEqual([p['state'] for _, p in n.handle(revert)['deliveries']], ['merged'])
        first = [d for d in n.handle(fix)['deliveries'] if d[1]['state'] == 'reverted']
        self.assertEqual(len(first), 1)
        second = [d for d in n.handle(fix)['deliveries'] if d[1]['state'] == 'reverted']
        self.assertEqual(first, second)

    def test_missing_commits_is_reported(self):
        out = Normalizer().handle(mr_hook(5, 'merged', merge_commit_sha=SHA_FIX, merged_at='2026-11-20T09:00:00Z'))
        self.assertTrue(out['revert_check_skipped'])

    def test_poster_stats_reports_backlog(self):
        relay = Relay(); relay.down = True
        poster = Poster(relay, lambda *args: None)
        poster.post('t', 'a', 'm', 'c', {}, '2026-11-20T10:00:00Z')
        self.assertEqual(poster.stats()['pending'], 1)

    def test_open_edits_do_not_emit(self):
        n = Normalizer()
        for _ in range(3):
            self.assertEqual(n.handle(mr_hook(6, 'opened', action='update'))['deliveries'], [])

    def test_ambiguous_commit_prefix_is_not_resolved(self):
        index = MergeIndex()
        index.merged('42', '1', 'abcdef0' + '1' * 33, 'time')
        index.merged('42', '2', 'abcdef0' + '2' * 33, 'time')
        self.assertEqual(index.find('42', 'abcdef0'), (None, None))

    def test_commits_api_failure_holds_hook(self):
        api = Api(fail=True)
        hook = mr_hook(5, 'merged', merge_commit_sha=SHA_FIX, merged_at='2026-11-20T09:00:00Z')
        with self.assertRaises(Held): Normalizer(api=api).handle(hook)
        api.fail = False
        self.assertEqual(Normalizer(api=api).handle(hook)['deliveries'][0][1]['state'], 'merged')

    def test_direct_push_revert_is_reported_not_emitted(self):
        n = Normalizer()
        n.handle(mr_hook(5, 'merged', merge_commit_sha=SHA_FIX, merged_at='2026-11-20 09:00:00 UTC'))
        out = n.handle({'object_kind': 'push', 'ref': 'refs/heads/main', 'project': {'id': GP, 'default_branch': 'main'},
                        'commits': [{'id': 'f' * 40, 'message': 'This reverts commit %s.' % SHA_FIX}]})
        self.assertEqual(out['deliveries'], [])
        self.assertEqual(out['unconfirmed_reverts'][0]['mr_id'], '5')

    def test_deployment_native_status_mapping_and_identity(self):
        n = Normalizer()
        def hook(status, at):
            return {'object_kind': 'deployment', 'project': {'id': GP}, 'deployment_id': 11, 'environment': 'staging', 'status': status,
                    'status_changed_at': at, 'commit_url': 'https://gitlab.invalid/p/-/commit/' + SHA_FIX}
        running = n.handle(hook('running', '2026-11-20 10:00:00 +0000'))['deliveries'][0]
        success = n.handle(hook('success', '2026-11-20 10:02:00 +0000'))['deliveries'][0]
        failed = n.handle(hook('failed', '2026-11-20 10:02:00 +0000'))['deliveries'][0]
        self.assertEqual([d[1]['state'] for d in (running, success, failed)], ['unknown', 'deployed', 'unknown'])
        self.assertEqual([d[1]['native_status'] for d in (running, success, failed)], ['running', 'success', 'failed'])
        self.assertEqual(len({running[0], success[0], failed[0]}), 3)
        rewritten = n.handle(hook('success', '2026-11-20 11:00:00 +0000'))['deliveries'][0]
        self.assertEqual(rewritten[0], success[0])  # event_time is content, not identity
        with self.assertRaises(ValueError): n.handle(dict(hook('success', '2026-11-20 10:00:00 +0000'), commit_url='x/abc'))

    def test_pipeline_mapping(self):
        n = Normalizer()
        def hook(status):
            return {'object_kind': 'pipeline', 'project': {'id': GP}, 'object_attributes': {'id': 3, 'status': status,
                    'created_at': '2026-11-20 10:00:00 UTC', 'finished_at': '2026-11-20 10:09:00 UTC'}}
        got = {s: n.handle(hook(s))['deliveries'][0][1] for s in ('scheduled', 'running', 'success', 'manual', 'skipped')}
        self.assertEqual({s: p['state'] for s, p in got.items()},
                         {'scheduled': 'pending', 'running': 'running', 'success': 'passed', 'manual': 'unknown', 'skipped': 'unknown'})
        self.assertEqual(got['success']['event_time'], '2026-11-20T10:09:00Z')
        self.assertEqual(got['running']['event_time'], '2026-11-20T10:00:00Z')
        linked = hook('success')
        linked['merge_request'] = {'iid': 7}
        linked['object_attributes']['url'] = 'https://gitlab.invalid/pipeline/3'
        normalized = n.handle(linked)['deliveries'][0][1]
        self.assertEqual((normalized['mr_id'], normalized['native_status']), ('7', 'success'))
        self.assertEqual(normalized['url'], 'https://gitlab.invalid/pipeline/3')


class FakeRegistry:
    def __init__(self, fail=None):
        self.calls, self.fail = [], fail

    def record_deployment(self, *args):
        self.calls.append(('deploy', args))
        if self.fail: raise ValueError(self.fail)
        return True

    def axis(self, *args):
        self.calls.append(('axis', args)); return True


class ApplyTests(unittest.TestCase):
    def deploy(self, **over):
        p = {'kind': 'deployment', 'gitlab_project_id': '42', 'deployment_id': '11', 'environment': 'staging', 'version': 'v1',
             'commit': SHA_FIX, 'event_time': '2026-11-20T10:02:00Z', 'state': 'deployed', 'native_status': 'success'}
        p.update(over); return p

    def test_deployment_calls_record_deployment_with_unix_time_and_native_status(self):
        r = FakeRegistry()
        self.assertEqual(apply_payload(r, self.deploy(), lambda *a: []), {'result': 'processed', 'stored': True})
        self.assertEqual(r.calls[0][1], ('42', 'staging', '11', 'v1', SHA_FIX, 'deployed', datetime(2026, 11, 20, 10, 2, tzinfo=timezone.utc).timestamp(), 'success'))

    def test_registry_rejections_dead_letter_others_propagate(self):
        for reason in ('event_time_in_future', 'deployment changed'):
            out = apply_payload(FakeRegistry(reason), self.deploy(), lambda *a: [])
            self.assertEqual(out, {'result': 'dead_letter', 'reason': reason.replace(' ', '_')})
        with self.assertRaises(ValueError): apply_payload(FakeRegistry('invalid deployment event'), self.deploy(), lambda *a: [])

    def test_merge_request_details_carry_commit_and_project(self):
        r = FakeRegistry()
        p = {'kind': 'merge_request', 'gitlab_project_id': '42', 'mr_id': '5', 'state': 'reverted', 'merge_commit': SHA_FIX,
             'revert_commit': SHA_REVERT, 'merged_at': '2026-11-20T09:00:00Z', 'event_time': '2026-11-21T09:00:00Z'}
        out = apply_payload(r, p, lambda gp, mr: ['bug-1'] if (gp, mr) == ('42', '5') else [])
        self.assertEqual(out['applied'], ['bug-1'])
        bug, axis, state, source, at, seq, details = r.calls[0][1]
        self.assertEqual((axis, state, source, seq), ('code_change', 'reverted', 'gitlab', 3))
        self.assertEqual((details['commit'], details['gitlab_project_id'], details['revert_commit']), (SHA_FIX, '42', SHA_REVERT))
        self.assertEqual(apply_payload(r, dict(p, superseded_by='9'), lambda *a: ['bug-1'])['result'], 'dead_letter')

    def test_merge_request_event_used_when_registry_has_it(self):
        class R(FakeRegistry):
            def merge_request_event(self, *args):
                self.calls.append(('mr', args))
                if args[1] == 'bad': raise ValueError('merge request changed')
                return 'applied'
        r = R()
        p = {'kind': 'merge_request', 'gitlab_project_id': '42', 'mr_id': '5', 'state': 'reverted', 'merge_commit': SHA_FIX,
             'revert_commit': SHA_REVERT, 'merged_at': '2026-11-20T09:00:00Z', 'event_time': '2026-11-21T09:00:00Z'}
        self.assertEqual(apply_payload(r, p, lambda *a: ['unused']), {'result': 'processed', 'outcome': 'applied'})
        self.assertEqual(r.calls[0][1], ('42', '5', 'reverted', datetime(2026, 11, 21, 9, tzinfo=timezone.utc).timestamp(), SHA_FIX, SHA_REVERT,
                                         datetime(2026, 11, 20, 9, tzinfo=timezone.utc).timestamp()))
        self.assertEqual(apply_payload(r, dict(p, mr_id='bad'), lambda *a: [])['reason'], 'merge_request_changed')

    def test_merge_request_url_is_forwarded_when_present(self):
        class R(FakeRegistry):
            def merge_request_event(self, *args, **kwargs):
                self.calls.append(('mr', args, kwargs))
                return 'applied'
        r = R()
        p = {'kind': 'merge_request', 'gitlab_project_id': '42', 'mr_id': '5', 'state': 'opened',
             'event_time': '2026-11-20T09:00:00Z', 'url': 'https://gitlab.invalid/p/-/merge_requests/5'}
        apply_payload(r, p, lambda *a: [])
        self.assertEqual(r.calls[0][2]['url'], p['url'])

    def test_inbox_processor_returns_only_after_record_deployment(self):
        order = []
        class R(FakeRegistry):
            def record_deployment(self, *a):
                order.append('record'); return True
        process = inbox_processor(lambda t, p: R(), lambda t, p: (lambda *a: []))
        body = envelope('t', 'p', self.deploy())
        result = process(None, ['t', 'p'], 'gitlab', body); order.append('returned')
        self.assertEqual(order, ['record', 'returned']); self.assertEqual(result['result'], 'processed')
        self.assertEqual(process(None, ['t', 'other'], 'gitlab', body)['result'], 'dead_letter')
        class Crash(FakeRegistry):
            def record_deployment(self, *a): raise ConnectionError('db gone')
        with self.assertRaises(ConnectionError):
            inbox_processor(lambda t, p: Crash(), lambda t, p: (lambda *a: []))(None, ['t', 'p'], 'gitlab', body)


class Relay:
    """Relay app-sink semantics: same key and payload replay the original event, another payload conflicts."""
    def __init__(self):
        self.deliveries, self.lose_answers, self.down, self.posts = {}, 0, False, 0

    def post(self, key, channel, payload):
        if self.down: raise ConnectionError('relay unavailable')
        text = json.dumps(payload, sort_keys=True)
        if key in self.deliveries:
            if self.deliveries[key][0] != text: raise Conflict('idempotency conflict')
            return {'event_id': self.deliveries[key][1], 'replayed': True}
        self.posts += 1
        self.deliveries[key] = (text, 'ev%d' % self.posts)
        if self.lose_answers:
            self.lose_answers -= 1; raise TimeoutError('answer lost')
        return {'event_id': self.deliveries[key][1], 'replayed': False}


class BuzzCallbackTests(unittest.TestCase):
    def setUp(self):
        self.relay = Relay(); self.bindings = []
        self.poster = Poster(self.relay, lambda did, b: self.bindings.append((did, b)), max_attempts=3)

    def test_lost_answer_is_reconciled_without_a_second_message(self):
        self.relay.lose_answers = 1
        rec = self.poster.post('t', 'alert1', 'msg1', 'chan', {'text': 'error'}, '2026-11-20T10:00:00Z')
        self.assertEqual(rec['state'], 'pending'); self.assertEqual(self.bindings, [])
        self.poster.reconcile('2026-11-20T10:01:00Z')
        self.assertEqual(self.relay.posts, 1)
        self.assertEqual(rec['state'], 'bound'); self.assertEqual(rec['buzz_event_id'], 'ev1')
        self.assertEqual(self.bindings[0][1]['event_time'], '2026-11-20T10:00:00Z')
        self.assertEqual(self.poster.metrics['replayed'], 1)

    def test_unanswered_post_dead_letters_and_is_never_bound(self):
        self.relay.down = True
        rec = self.poster.post('t', 'alert1', 'msg1', 'chan', {'text': 'error'}, '2026-11-20T10:00:00Z')
        self.poster.reconcile('2026-11-20T10:00:00Z'); self.poster.reconcile('2026-11-20T10:00:00Z'); self.poster.reconcile('2026-11-20T10:00:00Z')
        self.assertEqual(rec['state'], 'dead_letter'); self.assertEqual(rec['attempts'], 3)
        self.assertEqual(self.bindings, []); self.assertIsNone(rec['buzz_event_id'])

    def test_same_key_other_payload_conflicts_and_is_not_reposted(self):
        self.poster.post('t', 'alert1', 'msg1', 'chan', {'text': 'error'}, '2026-11-20T10:00:00Z')
        with self.assertRaises(Conflict): self.poster.post('t', 'alert1', 'msg1', 'chan', {'text': 'changed'}, '2026-11-20T10:00:00Z')
        self.assertEqual(self.relay.posts, 1)

    def test_binding_failure_keeps_post_pending_then_rebinds_same_event(self):
        calls = []
        def emit(did, b):
            calls.append(did)
            if len(calls) == 1: raise ConnectionError('registry down')
        poster = Poster(self.relay, emit)
        rec = poster.post('t', 'alert1', 'msg1', 'chan', {'text': 'error'}, '2026-11-20T10:00:00Z')
        self.assertEqual(rec['state'], 'binding_pending')
        poster.reconcile('2026-11-20T10:00:00Z')
        self.assertEqual(rec['state'], 'bound'); self.assertEqual(calls[0], calls[1]); self.assertEqual(self.relay.posts, 1)

    def test_binding_has_independent_retry_budget_and_preserves_event(self):
        def fail(*args): raise ConnectionError('registry down')
        poster = Poster(self.relay, fail, max_attempts=2, max_binding_attempts=4)
        rec = poster.post('t', 'a', 'm', 'c', {}, '2026-11-20T10:00:00Z')
        self.assertEqual(poster.metrics['binding_errors'], 1)
        for _ in range(3): poster.reconcile('2026-11-20T10:00:00Z')
        self.assertEqual((rec['state'], rec['buzz_event_id'], rec['binding_attempts']), ('binding_dead_letter', 'ev1', 4))
        self.assertEqual(self.relay.posts, 1)

    def test_relay_created_at_is_binding_time(self):
        class TimedRelay(Relay):
            def post(self, *args):
                return dict(super().post(*args), created_at=1795168800)
        emitted = []
        Poster(TimedRelay(), lambda _, b: emitted.append(b)).post('t', 'a', 'm', 'c', {}, '2026-11-20T10:00:00Z')
        self.assertEqual(emitted[0]['event_time'], '2026-11-20T10:00:00Z')

    def test_post_key_is_per_tenant_alert_and_message(self):
        self.assertNotEqual(post_key('t1', 'a', 'm'), post_key('t2', 'a', 'm'))
        self.assertNotEqual(post_key('t', 'a', 'm1'), post_key('t', 'a', 'm2'))


class SanitizerSafetyTests(unittest.TestCase):
    def test_rejects_token_email_and_ip_patterns(self):
        from sanitize import assert_safe
        for value in ('glpat-' + 'sampletoken', 'nsec1' + 'qqqqqqqq', 'someone' + '@example.invalid', '10.' + '2.3.4'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                assert_safe({'text': value})


class ReplayTests(unittest.TestCase):
    def test_fixture_replay_is_order_independent_and_idempotent(self):
        import collections
        from replay import load, notification_loss, project_of, replay
        root=__import__('replay').HERE.parent / 'fixtures' / 'prod-replay'
        if not root.exists(): self.skipTest('local production-derived replay fixtures unavailable')
        captures = load(root)
        starts = [c['event']['replay_info']['timerange_start'] for c in captures]
        self.assertEqual(starts, sorted(starts))
        class Mem:
            def __init__(self): self.items = {}
            def occurrence(self, source, key, signature, observed_at=None):
                if key in self.items and self.items[key] != signature: raise ValueError('occurrence changed')
                self.items[key] = signature
                return {'occurrence_id': key, 'bug_id': key, 'candidates': []}
        sinks = collections.defaultdict(Mem)
        fwd, m1, f1 = replay(captures, lambda p: sinks[p], 'event_time')
        rev, m2, f2 = replay(captures, lambda p: sinks[p], 'reversed')
        sig = lambda runs: sorted((p, g['message_id'], g['signature']) for _, p, gs in runs for g in gs)
        self.assertEqual(sig(fwd), sig(rev)); self.assertEqual(f1 + f2, [])
        self.assertEqual(sum(len(s.items) for s in sinks.values()), len(sig(fwd)))
        self.assertEqual({project_of(c) for c in captures}, set(sinks))
        loss = notification_loss(captures)
        self.assertEqual(loss['messages'], 120)
        self.assertGreater(loss['messages_beyond_backlog'], 0)


if __name__ == '__main__':
    unittest.main()
