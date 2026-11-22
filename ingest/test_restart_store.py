import copy
import unittest
from buzz_callback import Poster
import gitlab

class MergeSnapshotStore:
    def __init__(self):
        self._state = None
    def load(self):
        return copy.deepcopy(self._state)
    def save(self, state):
        self._state = copy.deepcopy(state)

class FakeGitLabApi:
    def __init__(self, commits_by_mr):
        self._commits_by_mr = commits_by_mr
    def merge_request_commits(self, gp, mr_id):
        return self._commits_by_mr.get((gp, mr_id), [])

class SnapshotStore(dict):
    def get(self, key, default=None):
        return copy.deepcopy(super().get(key, default))
    def __setitem__(self, key, value):
        super().__setitem__(key, copy.deepcopy(value))
    def items(self):
        return [(key, copy.deepcopy(value)) for key, value in super().items()]

class Relay:
    def __init__(self): self.calls = 0
    def post(self, key, channel, payload):
        self.calls += 1
        return {'event_id': 'event', 'created_at': 10}

class RestartTests(unittest.TestCase):
    def test_binding_retry_survives_restart_without_reposting(self):
        store, relay = SnapshotStore(), Relay()
        def fail(*args): raise RuntimeError('offline')
        first = Poster(relay, fail, store)
        first.post('tenant', 'alert', 'message', 'channel', {}, 10)
        deliveries = []
        second = Poster(relay, lambda *args: deliveries.append(args), store)
        second.reconcile(11)
        self.assertEqual(relay.calls, 1)
        self.assertEqual(len(deliveries), 1)
        self.assertEqual(next(iter(store.values()))['state'], 'bound')

    def test_gitlab_unresolved_revert_survives_restart(self):
        store = MergeSnapshotStore()
        api = FakeGitLabApi({('1', '20'): [{'id': 'rev1234567890', 'message': 'Revert "fix"\n\nThis reverts commit deadbeef1234.'}]})
        first = gitlab.Normalizer(index=gitlab.MergeIndex(store=store), api=api, default_branches={'1': 'main'})
        revert_mr = {
            'object_kind': 'merge_request',
            'project': {'id': 1},
            'object_attributes': {
                'iid': 20,
                'action': 'merge',
                'state': 'merged',
                'merge_commit_sha': 'rev1234567890',
                'merged_at': '2026-11-20T10:05:00Z',
                'updated_at': '2026-11-20T10:05:00Z',
                'target_branch': 'main',
            },
            'commits': [{
                'id': 'rev1234567890',
                'message': 'Revert "fix"\n\nThis reverts commit deadbeef1234.',
            }],
        }
        out1 = first.handle(revert_mr)
        self.assertEqual([p['state'] for _, p in out1['deliveries']], ['merged'])

        api = FakeGitLabApi({('1', '21'): [{'id': 'revabcdef1234', 'message': 'Revert "fix"\n\nThis reverts commit cafebabe1234.'}]})
        second = gitlab.Normalizer(index=gitlab.MergeIndex(store=store), api=api, default_branches={'1': 'main'})
        merge_hook = {
            'object_kind': 'merge_request',
            'project': {'id': 1},
            'object_attributes': {
                'iid': 10,
                'action': 'merge',
                'state': 'merged',
                'merge_commit_sha': 'deadbeef1234567890',
                'merged_at': '2026-11-20T10:00:00Z',
                'updated_at': '2026-11-20T10:00:00Z',
                'target_branch': 'main',
            },
        }
        out2 = second.handle(merge_hook)
        states = [p['state'] for _, p in out2['deliveries']]
        self.assertEqual(states, ['merged', 'reverted'])

    def test_gitlab_merge_index_survives_restart_for_later_revert(self):
        store = MergeSnapshotStore()
        first = gitlab.Normalizer(index=gitlab.MergeIndex(store=store), default_branches={'1': 'main'})
        merge_hook = {
            'object_kind': 'merge_request',
            'project': {'id': 1},
            'object_attributes': {
                'iid': 11,
                'action': 'merge',
                'state': 'merged',
                'merge_commit_sha': 'cafebabe12345678',
                'merged_at': '2026-11-20T10:00:00Z',
                'updated_at': '2026-11-20T10:00:00Z',
                'target_branch': 'main',
            },
        }
        out1 = first.handle(merge_hook)
        self.assertEqual([p['state'] for _, p in out1['deliveries']], ['merged'])

        api = FakeGitLabApi({('1', '21'): [{'id': 'revabcdef1234', 'message': 'Revert "fix"\n\nThis reverts commit cafebabe1234.'}]})
        second = gitlab.Normalizer(index=gitlab.MergeIndex(store=store), api=api, default_branches={'1': 'main'})
        revert_mr = {
            'object_kind': 'merge_request',
            'project': {'id': 1},
            'object_attributes': {
                'iid': 21,
                'action': 'merge',
                'state': 'merged',
                'merge_commit_sha': 'revabcdef1234',
                'merged_at': '2026-11-20T10:05:00Z',
                'updated_at': '2026-11-20T10:05:00Z',
                'target_branch': 'main',
            },
            'commits': [{
                'id': 'revabcdef1234',
                'message': 'Revert "fix"\n\nThis reverts commit cafebabe1234.',
            }],
        }
        out2 = second.handle(revert_mr)
        self.assertEqual([p['state'] for _, p in out2['deliveries']], ['merged', 'reverted'])
