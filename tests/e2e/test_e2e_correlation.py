"""Concurrent correlation: many occurrences of one error at once never merge bugs on their own.

Each run starts its threads on a barrier so the requests really overlap on the database.
"""
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor

import psycopg

import harness
from registry import Registry
from security import Principal

THREADS = 8


def together(n, fn):
    barrier = threading.Barrier(n)

    def run(i):
        barrier.wait(timeout=30)
        try:
            return 'ok', fn(i)
        except Exception as exc:
            return 'error', exc
    with ThreadPoolExecutor(max_workers=n) as pool:
        return list(pool.map(run, range(n)))


class CorrelationE2E(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dsn = harness.dsn()

    def setUp(self):
        self.tenant, self.project = harness.scope()
        self.store = Registry(self.dsn, self.tenant, self.project)

    def count(self, sql, *args):
        with psycopg.connect(self.dsn) as db:
            return db.execute(sql, (self.tenant, self.project, *args)).fetchone()[0]

    def test_same_occurrence_key_at_once_is_one_occurrence(self):
        results = together(THREADS, lambda i: self.store.occurrence('graylog', 'alert-1', 'sig-x'))
        self.assertEqual([r[0] for r in results], ['ok'] * THREADS, results)
        ids = {(r[1]['occurrence_id'], r[1]['bug_id']) for r in results}
        self.assertEqual(len(ids), 1)
        self.assertEqual(self.count('SELECT count(*) FROM occurrences WHERE tenant_id=%s AND project_id=%s'), 1)
        self.assertEqual(self.count('SELECT count(*) FROM bugs WHERE tenant_id=%s AND project_id=%s'), 1)

    def test_same_key_with_other_content_at_once_keeps_the_first(self):
        results = together(THREADS, lambda i: self.store.occurrence('graylog', 'alert-1', 'sig-%d' % (i % 2)))
        ok = [r[1] for r in results if r[0] == 'ok']
        errors = [r[1] for r in results if r[0] == 'error']
        self.assertTrue(ok)
        self.assertEqual(len({o['occurrence_id'] for o in ok}), 1)
        self.assertTrue(all(isinstance(e, ValueError) for e in errors), errors)
        self.assertEqual(len(ok) + len(errors), THREADS)
        self.assertEqual(self.count('SELECT count(*) FROM occurrences WHERE tenant_id=%s AND project_id=%s'), 1)

    def test_same_signature_at_once_gives_candidates_and_no_merge(self):
        results = together(THREADS, lambda i: self.store.occurrence('graylog', 'alert-%d' % i, 'sig-same'))
        self.assertEqual([r[0] for r in results], ['ok'] * THREADS, results)
        created = [r[1] for r in results]
        self.assertEqual(len({c['bug_id'] for c in created}), THREADS)
        # The signature lock serializes first occurrences: the k-th sees the k-1 earlier bugs, at most 5.
        self.assertEqual(sorted(len(c['candidates']) for c in created), sorted(min(k, 5) for k in range(THREADS)))
        for c in created:
            for cand in c['candidates']:
                self.assertNotEqual(cand['bug_id'], c['bug_id'])
                self.assertIsNone(cand['decision'])
        self.assertEqual(self.count('SELECT count(*) FROM bugs WHERE tenant_id=%s AND project_id=%s AND superseded_by IS NOT NULL'), 0)
        self.assertEqual(self.count('SELECT count(*) FROM candidates WHERE tenant_id=%s AND project_id=%s AND decision IS NOT NULL'), 0)
        # Every candidate points at an older bug, so no pair of bugs names each other.
        with psycopg.connect(self.dsn) as db:
            pairs = db.execute('''SELECT o.bug_id, c.bug_id FROM candidates c JOIN occurrences o ON o.tenant_id=c.tenant_id
                AND o.project_id=c.project_id AND o.id=c.occurrence_id WHERE c.tenant_id=%s AND c.project_id=%s''', (self.tenant, self.project)).fetchall()
        self.assertFalse({(a, b) for a, b in pairs} & {(b, a) for a, b in pairs})

    def test_concurrent_confirmations_of_one_occurrence_have_one_winner(self):
        first = [self.store.occurrence('graylog', 'old-%d' % i, 'sig-c') for i in range(3)]
        late = self.store.occurrence('graylog', 'late', 'sig-c')
        targets = [c['bug_id'] for c in late['candidates']]
        self.assertEqual(sorted(targets), sorted(o['bug_id'] for o in first))
        actor = Principal(self.tenant, self.project, 'reviewer')
        results = together(len(targets), lambda i: self.store.decide(late['occurrence_id'], targets[i], 'confirm', {'reason': 'same stack'}, actor))
        self.assertEqual(sum(r[0] == 'ok' for r in results), 1, results)
        self.assertEqual(self.count("SELECT count(*) FROM candidates WHERE tenant_id=%s AND project_id=%s AND occurrence_id=%s AND decision='confirm'", late['occurrence_id']), 1)

    def test_confirm_and_reject_need_evidence_and_an_actor_of_the_scope(self):
        a = self.store.occurrence('graylog', 'a', 'sig-e')
        b = self.store.occurrence('graylog', 'b', 'sig-e')
        for evidence, principal in (({}, Principal(self.tenant, self.project, 'r')), ({'reason': ' '}, Principal(self.tenant, self.project, 'r')),
                                    ({'reason': 'x'}, Principal(self.tenant, self.project, '')), ({'reason': 'x'}, Principal('other', self.project, 'r'))):
            with self.subTest(evidence=evidence, principal=principal):
                with self.assertRaises(ValueError):
                    self.store.decide(b['occurrence_id'], a['bug_id'], 'confirm', evidence, principal)
        self.assertEqual(self.count('SELECT count(*) FROM candidates WHERE tenant_id=%s AND project_id=%s AND decision IS NOT NULL'), 0)

    def test_concurrent_scopes_never_correlate(self):
        scopes = [harness.scope() for _ in range(4)]
        stores = [Registry(self.dsn, t, p) for t, p in scopes]
        results = together(len(stores) * 2, lambda i: stores[i % len(stores)].occurrence('graylog', 'k-%d' % i, 'sig-shared'))
        self.assertEqual([r[0] for r in results], ['ok'] * len(results))
        for i, (status, created) in enumerate(results):
            own = {r[1]['bug_id'] for j, r in enumerate(results) if j % len(stores) == i % len(stores)}
            self.assertTrue({c['bug_id'] for c in created['candidates']} <= own)


if __name__ == '__main__':
    unittest.main()
