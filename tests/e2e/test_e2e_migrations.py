"""Rollout and rollback of the registry migrations on a scratch database of the e2e server.

Rollout is rehearsed the way a running stack would see it: the database is first brought to an older
level (every migration up to BASELINE) and holds rows written at that level; then the newer
migrations are applied over those rows. Rollback reverses the newer migrations one step at a time,
newest first, and must keep the rows of the older level. `migrate.py down` has no target level, so the
one-step rollback runs each `.down.sql` and its bookkeeping in one transaction, as migrate.py does.
"""
import shutil
import tempfile
import threading
import time
import unittest
import uuid
from pathlib import Path

import psycopg

import harness
import migrate

# The level a stack already runs before this rollout: deployments with native status and the
# recheck-pending rows. Everything after it is rolled out and rolled back here.
BASELINE = '013_deployment_recheck_pending'


def names():
    return list(migrate.migration_files(profile='all'))


class MigrationsE2E(unittest.TestCase):
    def setUp(self):
        self.url = harness.scratch_database(self)
        self.root = migrate.ROOT
        self.addCleanup(setattr, migrate, 'ROOT', self.root)

    def use(self, subset):
        tmp = Path(tempfile.mkdtemp(prefix='brc-e2e-migrations-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        for name in subset:
            for suffix in ('.up.sql', '.down.sql'):
                shutil.copy(self.root / (name + suffix), tmp / (name + suffix))
        migrate.ROOT = tmp
        return tmp

    def applied(self):
        with psycopg.connect(self.url) as db:
            return [r[0] for r in db.execute('SELECT name FROM schema_migrations ORDER BY name').fetchall()]

    def tables(self):
        with psycopg.connect(self.url) as db:
            return {r[0] for r in db.execute("SELECT tablename FROM pg_tables WHERE schemaname='public'").fetchall()}

    def step_down(self, name):
        with psycopg.connect(self.url, autocommit=True) as db:
            with db.transaction():
                db.execute((self.root / (name + '.down.sql')).read_text())
                db.execute('DELETE FROM schema_migrations WHERE name=%s', (name,))

    def seed_baseline(self):
        """Rows a stack at BASELINE holds: a bug with a merged fix, two deployments and a derived row."""
        tenant, project = harness.scope()
        bug = str(uuid.uuid4())
        now = time.time()
        with psycopg.connect(self.url) as db:
            db.execute('INSERT INTO bugs (tenant_id,project_id,id,signature) VALUES (%s,%s,%s,%s)', (tenant, project, bug, 'sig'))
            db.execute('INSERT INTO occurrences (tenant_id,project_id,id,bug_id,source,occurrence_key,signature,observed_at,environment) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)',
                       (tenant, project, str(uuid.uuid4()), bug, 'graylog', 'k', 'sig', now - 1000, 'prod'))
            db.execute("INSERT INTO axes VALUES (%s,%s,%s,'code_change','','merged','gitlab',%s,1,%s)",
                       (tenant, project, bug, now - 900, '{"commit": "fix", "gitlab_project_id": "g"}'))
            for did, commit, at, state, native in (('1', 'release', now - 800, 'deployed', 'success'), ('2', 'release', now - 700, 'unknown', 'failed')):
                db.execute('''INSERT INTO deployments (tenant_id,project_id,gitlab_project_id,environment,deployment_id,version,commit,state,native_status,event_time,received_at)
                    VALUES (%s,%s,'g','prod',%s,%s,%s,%s,%s,%s,%s)''', (tenant, project, did, 'v' + did, commit, state, native, at, at))
            db.execute('''INSERT INTO bug_deployments (tenant_id,project_id,bug_id,gitlab_project_id,environment,state,containment,fix_commit,deployment_id,version,commit,
                event_time,check_method,reason,contained_merge_commit,contained_windows,checked_at,recheck_pending,unchecked_since)
                VALUES (%s,%s,%s,'g','prod','deployed','contained','fix','1','v1','release',%s,'stub',NULL,'fix','[]',%s,false,NULL)''', (tenant, project, bug, now - 800, now - 800))
            db.execute("INSERT INTO inbox (tenant_id,project_id,source,delivery_id,body_hash,body,processed_at) VALUES (%s,%s,'gitlab','d1','h','\\x7b7d',now())", (tenant, project))
            db.execute("INSERT INTO outbox (tenant_id,project_id,delivery_key,url,payload) VALUES (%s,%s,%s,'http://127.0.0.1:9/','{}')", (tenant, project, 'k-' + bug))
        return tenant, project, bug

    def counts(self, tenant, project):
        out = {}
        with psycopg.connect(self.url) as db:
            for table in ('bugs', 'occurrences', 'axes', 'deployments', 'inbox', 'outbox'):
                out[table] = db.execute('SELECT count(*) FROM %s WHERE tenant_id=%%s AND project_id=%%s' % table, (tenant, project)).fetchone()[0]
            out['deployed_success'] = db.execute("SELECT count(*) FROM deployments WHERE tenant_id=%s AND project_id=%s AND state='deployed' AND native_status='success'",
                                                 (tenant, project)).fetchone()[0]
        return out

    def test_up_down_up_on_an_empty_database(self):
        harness.run_migrations(self.url, 'up')
        self.assertEqual(self.applied(), names())
        full = self.tables()
        harness.run_migrations(self.url, 'down')
        self.assertEqual(self.applied(), [])
        self.assertEqual(self.tables(), {'schema_migrations'})
        harness.run_migrations(self.url, 'up')
        self.assertEqual(self.applied(), names())
        self.assertEqual(self.tables(), full)

    def test_rollout_over_baseline_rows_then_step_rollback_keeps_them(self):
        all_names = names()
        self.assertIn(BASELINE, all_names)
        newer = [n for n in all_names if n > BASELINE]
        self.use([n for n in all_names if n <= BASELINE])
        harness.run_migrations(self.url, 'up')
        tenant, project, bug = self.seed_baseline()
        before = self.counts(tenant, project)
        migrate.ROOT = self.root
        harness.run_migrations(self.url, 'up')
        self.assertEqual(self.applied(), all_names)
        self.assertEqual(self.counts(tenant, project), before)
        with psycopg.connect(self.url) as db:
            row = db.execute("SELECT state FROM bug_deployments WHERE tenant_id=%s AND project_id=%s AND bug_id=%s", (tenant, project, bug)).fetchone()
        # The derived row is kept (or re-marked for a recheck), never silently dropped by the rollout.
        self.assertIsNotNone(row)
        for name in reversed(newer):
            with self.subTest(rollback=name):
                self.step_down(name)
                self.assertEqual(self.counts(tenant, project), before)
        self.assertEqual(self.applied(), [n for n in all_names if n <= BASELINE])
        harness.run_migrations(self.url, 'up')
        self.assertEqual(self.applied(), all_names)
        self.assertEqual(self.counts(tenant, project), before)

    def test_each_newer_migration_rolls_back_and_forward_alone(self):
        all_names = names()
        harness.run_migrations(self.url, 'up')
        for name in reversed([n for n in all_names if n > BASELINE]):
            with self.subTest(migration=name):
                for later in reversed([n for n in all_names if n >= name]):
                    self.step_down(later)
                self.assertEqual(self.applied(), [n for n in all_names if n < name])
                harness.run_migrations(self.url, 'up')
                self.assertEqual(self.applied(), all_names)

    def test_a_changed_applied_migration_is_refused(self):
        tmp = self.use(names())
        harness.run_migrations(self.url, 'up')
        target = tmp / (names()[0] + '.up.sql')
        target.write_text(target.read_text() + '\n-- edited after apply\n')
        with self.assertRaisesRegex(ValueError, 'migration changed'):
            harness.run_migrations(self.url, 'up')
        with self.assertRaisesRegex(ValueError, 'migration changed'):
            harness.run_migrations(self.url, 'down')
        self.assertEqual(self.applied(), names())

    def test_an_unpaired_migration_is_refused_before_touching_the_database(self):
        tmp = self.use(names())
        (tmp / '999_unpaired.up.sql').write_text('CREATE TABLE never_created (x int);')
        with self.assertRaisesRegex(ValueError, 'missing down migration'):
            harness.run_migrations(self.url, 'up')
        self.assertNotIn('never_created', self.tables())

    def test_concurrent_rollouts_apply_each_migration_once(self):
        errors = []
        barrier = threading.Barrier(3)

        def run():
            try:
                barrier.wait(timeout=30)
                harness.run_migrations(self.url, 'up')
            except Exception as exc:
                errors.append(exc)
        threads = [threading.Thread(target=run) for _ in range(3)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(120)
        self.assertEqual(errors, [])
        self.assertEqual(self.applied(), names())


if __name__ == '__main__':
    unittest.main()
