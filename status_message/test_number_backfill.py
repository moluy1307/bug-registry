import os
import pathlib
import unittest
import uuid
import psycopg


class NumberBackfillTest(unittest.TestCase):
    def test_creation_time_precedes_occurrence_receipt(self):
        sql = (pathlib.Path(__file__).resolve().parents[1] / 'migrations' / '023_bug_numbers.up.sql').read_text()
        with psycopg.connect(os.environ['REGISTRY_DATABASE_URL']) as db:
            with self.assertRaisesRegex(RuntimeError, 'rollback'):
                with db.transaction():
                    db.execute('CREATE SCHEMA backfill_test')
                    db.execute('SET LOCAL search_path TO backfill_test')
                    db.execute('CREATE TABLE bugs (tenant_id text, project_id text, id uuid, created_at timestamptz)')
                    db.execute('CREATE TABLE occurrences (tenant_id text, project_id text, bug_id uuid, received_at timestamptz)')
                    for table in ('axis_events', 'axes', 'message_bindings', 'bug_deployments', 'candidates'):
                        db.execute('CREATE TABLE ' + table + ' (tenant_id text, project_id text, bug_id uuid)')
                    older, newer = uuid.uuid4(), uuid.uuid4()
                    db.execute("INSERT INTO bugs VALUES ('t','p',%s,'2024-01-01'),('t','p',%s,'2024-01-02')", (older,newer))
                    db.execute("INSERT INTO occurrences VALUES ('t','p',%s,'2024-02-02'),('t','p',%s,'2024-02-01')", (older,newer))
                    db.execute(sql)
                    rows = db.execute('SELECT id,bug_number FROM bugs ORDER BY bug_number').fetchall()
                    self.assertEqual(rows, [(older,1),(newer,2)])
                    raise RuntimeError('rollback')

    def test_scope_numbers_are_unique_concurrent_and_never_reused(self):
        from concurrent.futures import ThreadPoolExecutor
        from registry import Registry
        from security import Principal
        tenant, project = 'fixture', uuid.uuid4().hex
        store = Registry(os.environ['REGISTRY_DATABASE_URL'], tenant, project)
        def create(i):
            return store.occurrence('graylog', 'event-' + str(i), 'same', observed_at=100)['bug_id']
        with ThreadPoolExecutor(max_workers=5) as pool:
            bugs = list(pool.map(create, range(8)))
        with store.connect() as db:
            rows = db.execute('SELECT id,bug_number FROM bugs WHERE tenant_id=%s AND project_id=%s', (tenant, project)).fetchall()
        numbers = {str(row['id']): row['bug_number'] for row in rows}
        self.assertEqual(len(set(numbers.values())), 8)
        with store.connect() as db:
            candidate = db.execute('SELECT occurrence_id,bug_id FROM candidates WHERE tenant_id=%s AND project_id=%s LIMIT 1', (tenant, project)).fetchone()
        store.decide(str(candidate['occurrence_id']), str(candidate['bug_id']), 'confirm', {'reason': 'same'}, Principal(tenant, project, 'fixture'))
        new_bug = create(9)
        with store.connect() as db:
            rows = db.execute('SELECT id,bug_number FROM bugs WHERE tenant_id=%s AND project_id=%s', (tenant, project)).fetchall()
        after = {str(row['id']): row['bug_number'] for row in rows}
        self.assertTrue(all(after[k] == v for k, v in numbers.items()))
        self.assertGreater(after[new_bug], max(numbers.values()))
        other = Registry(os.environ['REGISTRY_DATABASE_URL'], tenant, uuid.uuid4().hex)
        first = other.occurrence('graylog', 'event', 'other', observed_at=100)['bug_id']
        with other.connect() as db:
            number = db.execute('SELECT bug_number FROM bugs WHERE tenant_id=%s AND project_id=%s AND id=%s', (tenant, other.project_id, first)).fetchone()['bug_number']
        self.assertEqual(number, 1)
