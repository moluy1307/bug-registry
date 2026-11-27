import os
import unittest
import uuid
from registry import Registry
from security import Principal

class AlertEvidenceTest(unittest.TestCase):
    def test_searched_occurrence_follows_manually_confirmed_alert(self):
        self.decide('confirm')
        found = self.r.occurrence('graylog', 'alert', 'same', observed_at=101)
        self.assertEqual(found['bug_id'], self.base['bug_id'])

    def setUp(self):
        self.r = Registry(os.environ['REGISTRY_DATABASE_URL'], 'fixture', uuid.uuid4().hex)
        self.p = Principal('fixture', self.r.project_id, 'reviewer')
        self.base = self.r.occurrence('graylog', 'log', 'same', observed_at=100)
        self.alert = self.r.occurrence('graylog_alert', 'alert', 'same', observed_at=101)
    def decide(self, decision):
        self.r.decide(self.alert['occurrence_id'], self.base['bug_id'], decision, {'reason':'same'}, self.p)
    def test_confirm_keeps_evidence_and_records_link(self):
        self.decide('confirm')
        with self.r.connect() as db:
            row = db.execute('SELECT bug_id FROM occurrences WHERE id=%s', (self.alert['occurrence_id'],)).fetchone()
            link = db.execute('SELECT bug_id,actor FROM confirmed_alert_links WHERE occurrence_id=%s', (self.alert['occurrence_id'],)).fetchone()
        self.assertEqual(str(row['bug_id']), self.alert['bug_id'])
        self.assertEqual((str(link['bug_id']), link['actor']), (self.base['bug_id'], 'reviewer'))
        self.assertEqual(self.r.get(self.base['bug_id'])['occurrences'], 1)
        self.assertEqual(self.r.get(self.alert['bug_id'])['occurrences'], 0)
        with self.assertRaises(ValueError): self.decide('confirm')
    def test_reject_remains_available(self):
        self.decide('reject')
        with self.r.connect() as db:
            self.assertIsNone(db.execute('SELECT 1 FROM confirmed_alert_links WHERE occurrence_id=%s', (self.alert['occurrence_id'],)).fetchone())
    def test_graylog_confirm_still_moves(self):
        other = self.r.occurrence('graylog', 'other', 'same', observed_at=102)
        self.r.decide(other['occurrence_id'], self.base['bug_id'], 'confirm', {'reason':'same'}, self.p)
        self.assertEqual(self.r.get(self.base['bug_id'])['occurrences'], 2)

    def test_annotation_replay_resolves_confirmed_link_and_merge(self):
        from api.alert_annotation import annotate
        from ingest.graylog import fingerprint, normalized_message
        payload = {'backlog': [{'message': {'gl2_message_id':'alert', 'message':'same', 'timestamp':'1970-01-01T00:01:41Z'}}]}
        r = Registry(os.environ['REGISTRY_DATABASE_URL'], 'fixture', uuid.uuid4().hex)
        base = r.occurrence('graylog', 'log', fingerprint(normalized_message('same')), observed_at=100)
        status, first = annotate(r, payload)
        with r.connect() as db:
            occ = db.execute("SELECT id FROM occurrences WHERE tenant_id=%s AND project_id=%s AND source='graylog_alert'", ('fixture',r.project_id)).fetchone()
        r.decide(occ['id'],base['bug_id'],'confirm',{'reason':'same'},Principal('fixture',r.project_id,'reviewer'))
        status, second = annotate(r, payload)
        self.assertEqual(status, 200)
        self.assertEqual(second['bug_id'], base['bug_id'])
        self.assertNotEqual(first['bug_id'], second['bug_id'])

    def test_merge_with_alert_evidence_preserves_alert_and_resolves_snapshot(self):
        from status_message.snapshot import read_snapshot
        other = self.r.occurrence('graylog', 'second', 'same', observed_at=102)
        with self.r.connect() as db:
            db.execute('UPDATE occurrences SET bug_id=%s WHERE id=%s', (other['bug_id'], self.alert['occurrence_id']))
        self.r.decide(other['occurrence_id'], self.base['bug_id'], 'confirm', {'reason':'same'}, self.p)
        snapshot = read_snapshot(self.r, other['bug_id'])
        self.assertEqual(snapshot['occurrences'], 2)
        with self.r.connect() as db:
            self.assertEqual(str(db.execute('SELECT bug_id FROM occurrences WHERE id=%s', (self.alert['occurrence_id'],)).fetchone()['bug_id']), other['bug_id'])

    def test_linked_alert_snapshot_uses_confirmed_bug(self):
        from status_message.snapshot import read_snapshot
        self.decide('confirm')
        self.assertEqual(read_snapshot(self.r, self.alert['bug_id'])['occurrences'], 1)
