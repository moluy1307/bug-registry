import os
import pathlib
import unittest
import uuid

import psycopg


class CanonicalBackfillTest(unittest.TestCase):
    def test_existing_posted_aliases_are_preserved(self):
        root = pathlib.Path(__file__).resolve().parents[1] / 'migrations'
        target, alias, occurrence = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
        with psycopg.connect(os.environ['REGISTRY_DATABASE_URL']) as db:
            with self.assertRaisesRegex(RuntimeError, 'rollback'):
                with db.transaction():
                    db.execute('CREATE SCHEMA canonical_backfill_test')
                    db.execute('SET LOCAL search_path TO canonical_backfill_test')
                    for file in sorted(root.glob('*.up.sql')):
                        if file.name.startswith('027_'):
                            break
                        db.execute(file.read_text())
                    db.execute("INSERT INTO bugs (tenant_id,project_id,id,signature) VALUES ('t','p',%s,'sig'),('t','p',%s,'sig')", (target, alias))
                    db.execute("INSERT INTO occurrences (tenant_id,project_id,id,bug_id,source,occurrence_key,signature,observed_at) VALUES ('t','p',%s,%s,'graylog_alert','key','sig',100)", (occurrence, alias))
                    db.execute("INSERT INTO confirmed_alert_links (tenant_id,project_id,occurrence_id,bug_id,actor) VALUES ('t','p',%s,%s,'reviewer')", (occurrence, target))
                    db.execute("UPDATE status_outbox SET event_id=CASE WHEN bug_id=%s THEN 'target' ELSE 'alias' END,delivered_hash='sent',state='idle'", (target,))
                    db.execute((root / '027_canonical_status.up.sql').read_text())
                    rows = db.execute('SELECT bug_id,state,event_id,retired FROM status_outbox ORDER BY bug_id').fetchall()
                    by_id = {row[0]: row[1:] for row in rows}
                    self.assertEqual(by_id[target], ('pending', 'target', False))
                    self.assertEqual(by_id[alias], ('idle', 'alias', True))
                    raise RuntimeError('rollback')
