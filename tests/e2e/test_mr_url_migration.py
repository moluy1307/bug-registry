import os
import pathlib
import unittest

import psycopg

DSN = os.environ.get('REGISTRY_DATABASE_URL') or os.environ.get('BRC_E2E_DATABASE_URL')
MIGRATIONS = pathlib.Path(__file__).resolve().parents[2] / 'migrations'


@unittest.skipUnless(DSN, 'local registry database required')
class MergeRequestUrlMigrationTest(unittest.TestCase):
    def test_up_and_down_against_temporary_table(self):
        # PostgreSQL resolves the temporary table first; this never alters the real table.
        with psycopg.connect(DSN) as db:
            db.execute('CREATE TEMPORARY TABLE merge_requests (id integer) ON COMMIT DROP')
            db.execute((MIGRATIONS / '030_merge_request_url.up.sql').read_text())
            db.execute("INSERT INTO merge_requests (id,url,url_event_time) VALUES (1,'https://gitlab.invalid/mr/1',123)")
            self.assertEqual(db.execute('SELECT url FROM merge_requests').fetchone()[0], 'https://gitlab.invalid/mr/1')
            db.execute((MIGRATIONS / '030_merge_request_url.down.sql').read_text())
            cols = db.execute("SELECT attname FROM pg_attribute WHERE attrelid='pg_temp.merge_requests'::regclass AND attnum>0 AND NOT attisdropped").fetchall()
            self.assertEqual(cols, [('id',)])
