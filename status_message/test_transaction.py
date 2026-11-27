import os
import unittest
import uuid
from registry import Registry

DSN = os.environ['REGISTRY_DATABASE_URL']

class TransactionalStatusTest(unittest.TestCase):
    def test_issue_and_pipeline_changes_enqueue_atomically(self):
        store = Registry(DSN, 'fixture', uuid.uuid4().hex)
        bug = store.occurrence('graylog', 'issue-pipeline', 'sig', observed_at=100)['bug_id']
        scope = (store.tenant_id, store.project_id)
        with store.connect() as db:
            db.execute("INSERT INTO merge_requests (tenant_id,project_id,gitlab_project_id,mr_id,state,event_time) VALUES (%s,%s,'g','1','opened',100)", scope)
            db.execute("INSERT INTO bug_merge_requests (tenant_id,project_id,bug_id,gitlab_project_id,mr_id,linked_at) VALUES (%s,%s,%s,'g','1',100)", (*scope, bug))
        statements = [
            ("INSERT INTO gitlab_issue_links (tenant_id,project_id,gitlab_project_id,issue_iid,bug_id,state,event_time) VALUES (%s,%s,'g','2',%s,'opened',100)", (*scope, bug)),
            ("INSERT INTO gitlab_pipelines (tenant_id,project_id,gitlab_project_id,pipeline_id,mr_id,state,native_status,event_time) VALUES (%s,%s,'g','3','1','passed','success',100)", scope),
            ("INSERT INTO archon_runs (tenant_id,project_id,dispatch_key,bug_id,state,dispatched_at,event_time) VALUES (%s,%s,'dispatch',%s,'running',100,100)", (*scope, bug)),
        ]
        for sql, args in statements:
            with store.connect() as db:
                db.execute('DELETE FROM status_outbox WHERE tenant_id=%s AND project_id=%s', scope)
            with self.assertRaises(RuntimeError):
                with store.connect() as db:
                    db.execute(sql, args)
                    self.assertIsNotNone(db.execute('SELECT 1 FROM status_outbox WHERE tenant_id=%s AND project_id=%s AND bug_id=%s', (*scope, bug)).fetchone())
                    raise RuntimeError('rollback')
            with store.connect() as db:
                self.assertIsNone(db.execute('SELECT 1 FROM status_outbox WHERE tenant_id=%s AND project_id=%s', scope).fetchone())

    def test_pipeline_change_requeues_only_linked_scope(self):
        store = Registry(DSN, 'fixture', uuid.uuid4().hex)
        one = store.occurrence('graylog', 'one', 'a', observed_at=100)['bug_id']
        two = store.occurrence('graylog', 'two', 'b', observed_at=101)['bug_id']
        scope = (store.tenant_id, store.project_id)
        with store.connect() as db:
            for mid, bug in [('1', one), ('2', two)]:
                db.execute("INSERT INTO merge_requests (tenant_id,project_id,gitlab_project_id,mr_id,state,event_time) VALUES (%s,%s,'g',%s,'opened',100)", (*scope, mid))
                db.execute("INSERT INTO bug_merge_requests (tenant_id,project_id,bug_id,gitlab_project_id,mr_id,linked_at) VALUES (%s,%s,%s,'g',%s,100)", (*scope, bug, mid))
            db.execute("INSERT INTO gitlab_pipelines (tenant_id,project_id,gitlab_project_id,pipeline_id,mr_id,state,native_status,event_time) VALUES (%s,%s,'g','3','1','pending','pending',100)", scope)
            db.execute('DELETE FROM status_outbox WHERE tenant_id=%s AND project_id=%s', scope)
            db.execute("UPDATE gitlab_pipelines SET mr_id='2',state='passed',native_status='success' WHERE tenant_id=%s AND project_id=%s AND pipeline_id='3'", scope)
            rows = db.execute('SELECT bug_id FROM status_outbox WHERE tenant_id=%s AND project_id=%s', scope).fetchall()
            self.assertEqual({str(row['bug_id']) for row in rows}, {one, two})
            db.execute('DELETE FROM status_outbox WHERE tenant_id=%s AND project_id=%s', scope)
            db.execute("DELETE FROM gitlab_pipelines WHERE tenant_id=%s AND project_id=%s AND pipeline_id='3'", scope)
            rows = db.execute('SELECT bug_id FROM status_outbox WHERE tenant_id=%s AND project_id=%s', scope).fetchall()
            self.assertEqual({str(row['bug_id']) for row in rows}, {two})

    def test_numbering_and_axis_enqueue_rollback(self):
        store = Registry(DSN, 'fixture', uuid.uuid4().hex)
        bug = store.occurrence('graylog', 'one', 'sig', observed_at=100)['bug_id']
        with store.connect() as db:
            number = db.execute('SELECT bug_number FROM bugs WHERE tenant_id=%s AND project_id=%s AND id=%s', (store.tenant_id, store.project_id, bug)).fetchone()['bug_number']
            self.assertEqual(number, 1)
            db.execute('DELETE FROM status_outbox WHERE tenant_id=%s AND project_id=%s AND bug_id=%s', (store.tenant_id, store.project_id, bug))
        try:
            with store.connect() as db:
                db.execute("INSERT INTO axes (tenant_id,project_id,bug_id,axis,environment,state,source,observed_at,sequence,details) VALUES (%s,%s,%s,'investigation','','new','test',100,1,'{}')", (store.tenant_id,store.project_id,bug))
                self.assertIsNotNone(db.execute('SELECT 1 FROM status_outbox WHERE tenant_id=%s AND project_id=%s AND bug_id=%s', (store.tenant_id,store.project_id,bug)).fetchone())
                raise RuntimeError('rollback')
        except RuntimeError:
            pass
        with store.connect() as db:
            self.assertIsNone(db.execute('SELECT 1 FROM status_outbox WHERE tenant_id=%s AND project_id=%s AND bug_id=%s', (store.tenant_id,store.project_id,bug)).fetchone())

    def test_moving_occurrence_queues_both_bugs(self):
        store = Registry(DSN, 'fixture', uuid.uuid4().hex)
        old = store.occurrence('graylog', 'one', 'sig1', observed_at=100)['bug_id']
        new = store.occurrence('graylog', 'two', 'sig2', observed_at=101)['bug_id']
        with store.connect() as db:
            db.execute('DELETE FROM status_outbox WHERE tenant_id=%s AND project_id=%s', (store.tenant_id, store.project_id))
            db.execute('UPDATE occurrences SET bug_id=%s WHERE tenant_id=%s AND project_id=%s AND bug_id=%s', (new, store.tenant_id, store.project_id, old))
            rows = db.execute('SELECT bug_id FROM status_outbox WHERE tenant_id=%s AND project_id=%s', (store.tenant_id, store.project_id)).fetchall()
            self.assertEqual({str(row['bug_id']) for row in rows}, {old, new})

    def test_binding_enqueue_rolls_back_with_binding(self):
        store = Registry(DSN, 'fixture', uuid.uuid4().hex)
        bug = store.occurrence('graylog', 'one', 'sig', observed_at=100)['bug_id']
        store.bind_channel('channel-' + store.project_id)
        with store.connect() as db:
            db.execute('DELETE FROM status_outbox WHERE tenant_id=%s AND project_id=%s', (store.tenant_id, store.project_id))
        with self.assertRaises(RuntimeError):
            with store.connect() as db:
                db.execute('INSERT INTO message_bindings VALUES (%s,%s,%s,%s,%s,%s,%s,%s)', (store.tenant_id, store.project_id, 'channel-' + store.project_id, 'root', bug, 'alert', 1, 1))
                self.assertIsNotNone(db.execute('SELECT 1 FROM status_outbox WHERE tenant_id=%s AND project_id=%s AND bug_id=%s', (store.tenant_id, store.project_id, bug)).fetchone())
                raise RuntimeError('rollback')
        with store.connect() as db:
            self.assertIsNone(db.execute('SELECT 1 FROM status_outbox WHERE tenant_id=%s AND project_id=%s AND bug_id=%s', (store.tenant_id, store.project_id, bug)).fetchone())
            self.assertIsNone(db.execute('SELECT 1 FROM message_bindings WHERE tenant_id=%s AND project_id=%s AND bug_id=%s', (store.tenant_id, store.project_id, bug)).fetchone())

    def test_supersession_enqueue_rolls_back(self):
        store = Registry(DSN, 'fixture', uuid.uuid4().hex)
        old = store.occurrence('graylog', 'one', 'sig1', observed_at=100)['bug_id']
        new = store.occurrence('graylog', 'two', 'sig2', observed_at=101)['bug_id']
        with store.connect() as db:
            db.execute('DELETE FROM status_outbox WHERE tenant_id=%s AND project_id=%s', (store.tenant_id, store.project_id))
        with self.assertRaises(RuntimeError):
            with store.connect() as db:
                db.execute('UPDATE bugs SET superseded_by=%s WHERE tenant_id=%s AND project_id=%s AND id=%s', (new, store.tenant_id, store.project_id, old))
                self.assertIsNotNone(db.execute('SELECT 1 FROM status_outbox WHERE tenant_id=%s AND project_id=%s AND bug_id=%s', (store.tenant_id, store.project_id, new)).fetchone())
                raise RuntimeError('rollback')
        with store.connect() as db:
            self.assertIsNone(db.execute('SELECT 1 FROM status_outbox WHERE tenant_id=%s AND project_id=%s', (store.tenant_id, store.project_id)).fetchone())
            self.assertIsNone(db.execute('SELECT superseded_by FROM bugs WHERE tenant_id=%s AND project_id=%s AND id=%s', (store.tenant_id, store.project_id, old)).fetchone()['superseded_by'])

    def test_occurrence_candidate_and_deployment_enqueue_rollback(self):
        store = Registry(DSN, 'fixture', uuid.uuid4().hex)
        first = store.occurrence('graylog', 'one', 'same', observed_at=100)
        second = store.occurrence('graylog', 'two', 'same', observed_at=101)
        scope = (store.tenant_id, store.project_id)
        with store.connect() as db:
            db.execute('DELETE FROM status_outbox WHERE tenant_id=%s AND project_id=%s', scope)
        statements = [
            ('UPDATE occurrences SET bug_id=%s WHERE tenant_id=%s AND project_id=%s AND id=%s', (first['bug_id'], *scope, second['occurrence_id'])),
            ("UPDATE candidates SET decision='reject' WHERE tenant_id=%s AND project_id=%s AND occurrence_id=%s AND bug_id=%s", (*scope, second['occurrence_id'], first['bug_id'])),
            ("INSERT INTO bug_deployments (tenant_id,project_id,bug_id,gitlab_project_id,environment,state,containment,fix_commit,deployment_id,version,commit,event_time,check_method,checked_at,reason) VALUES (%s,%s,%s,'fixture','test','unknown','undetermined','','','','',100,'none',100,'merge_time_unknown')", (*scope, first['bug_id']))]
        for sql, args in statements:
            with self.assertRaises(RuntimeError):
                with store.connect() as db:
                    db.execute(sql, args)
                    self.assertIsNotNone(db.execute('SELECT 1 FROM status_outbox WHERE tenant_id=%s AND project_id=%s', scope).fetchone())
                    raise RuntimeError('rollback')
            with store.connect() as db:
                self.assertIsNone(db.execute('SELECT 1 FROM status_outbox WHERE tenant_id=%s AND project_id=%s', scope).fetchone())
