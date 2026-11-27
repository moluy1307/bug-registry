import os
import unittest
import uuid

from registry import Registry
from status_message.snapshot import read_snapshot


DSN = os.environ['REGISTRY_DATABASE_URL']


class SnapshotTest(unittest.TestCase):
    def test_graylog_alert_and_search_same_verified_id_share_bug_in_either_order(self):
        for first, second in [('graylog_alert', 'graylog'), ('graylog', 'graylog_alert')]:
            registry = Registry(DSN, 'test', uuid.uuid4().hex)
            a = registry.occurrence(first, 'verified-gl2-id', 'signature', observed_at=100)
            b = registry.occurrence(second, 'verified-gl2-id', 'signature', observed_at=100)
            self.assertEqual(a['bug_id'], b['bug_id'])
            self.assertEqual(read_snapshot(registry, a['bug_id'])['occurrences'], 1)

    def test_concurrent_graylog_sources_share_only_their_scoped_message(self):
        from concurrent.futures import ThreadPoolExecutor
        registry = Registry(DSN, 'test', uuid.uuid4().hex)
        with ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(registry.occurrence, 'graylog_alert', 'gl2-race', 'signature', 100)
            second = pool.submit(registry.occurrence, 'graylog', 'gl2-race', 'signature', 100)
            self.assertEqual(first.result(timeout=10)['bug_id'], second.result(timeout=10)['bug_id'])
        other = Registry(DSN, 'other', registry.project_id)
        isolated = other.occurrence('graylog', 'gl2-race', 'signature', 100)
        self.assertIsNone(read_snapshot(registry, isolated['bug_id']))

    def test_mr_url_is_persisted_scoped_and_survives_missing_and_stale_url(self):
        registry = Registry(DSN, 'test', uuid.uuid4().hex)
        bug = registry.occurrence('graylog', 'url-event', 'signature', observed_at=100)['bug_id']
        registry.link_merge_request(bug, 'gitlab-project', '7', 'test', 'confirmed link')
        url = 'https://gitlab.invalid/group/project/-/merge_requests/7'
        registry.merge_request_event('gitlab-project', '7', 'opened', 102, url=url)
        registry.merge_request_event('gitlab-project', '7', 'opened', 104, url=url)
        registry.merge_request_event('gitlab-project', '7', 'opened', 105)
        registry.merge_request_event('gitlab-project', '7', 'opened', 103, url='https://old.invalid/mr/7')
        self.assertEqual(read_snapshot(registry, bug)['merge_requests'][0]['url'], url)
        self.assertIsNone(read_snapshot(Registry(DSN, 'other', registry.project_id), bug))

    def test_placeholder_mr_does_not_overflow_timestamp(self):
        registry = Registry(DSN, 'test', uuid.uuid4().hex)
        bug = registry.occurrence('graylog_alert', 'event-placeholder', 'signature', observed_at=100)['bug_id']
        registry.link_merge_request(bug, 'project', 'pending-mr', 'test', 'link before webhook')
        snapshot = read_snapshot(registry, bug)
        self.assertEqual(snapshot['merge_requests'][0]['state'], 'unknown')
        self.assertIsNone(snapshot['updated_at'])

    def test_candidate_uses_scoped_bug_number_not_internal_uuid(self):
        registry = Registry(DSN, 'test', uuid.uuid4().hex)
        first = registry.occurrence('graylog', 'first-candidate', 'signature', observed_at=100)
        second = registry.occurrence('graylog', 'second-candidate', 'signature', observed_at=101)
        registry.bind_channel('channel-' + registry.project_id)
        registry.bind_message('first-alert', 'channel-' + registry.project_id, 'first-root', first['bug_id'], 100)
        registry.bind_message('second-alert', 'channel-' + registry.project_id, 'second-root', second['bug_id'], 101)
        snapshot = read_snapshot(registry, second['bug_id'], channel_id='channel-' + registry.project_id)
        self.assertEqual(snapshot['candidates'][0]['bug_id'], 'BUG-1')

    def test_candidate_from_different_channel_is_not_disclosed(self):
        registry = Registry(DSN, 'test', uuid.uuid4().hex)
        first = registry.occurrence('graylog', 'private-candidate', 'signature', observed_at=100)
        second = registry.occurrence('graylog', 'public-alert', 'signature', observed_at=101)
        for suffix, bug in [('private', first['bug_id']), ('public', second['bug_id'])]:
            channel = suffix + '-' + registry.project_id
            registry.bind_channel(channel)
            registry.bind_message(suffix, channel, suffix + '-root', bug, 100)
        snapshot = read_snapshot(registry, second['bug_id'], channel_id='public-' + registry.project_id)
        self.assertEqual(snapshot['candidates'], [])

    def test_latest_archon_run_comes_from_scoped_run_records(self):
        registry = Registry(DSN, 'test', uuid.uuid4().hex)
        bug = registry.occurrence('graylog', 'event', 'signature', observed_at=100)['bug_id']
        with registry.connect() as db:
            scope = (registry.tenant_id, registry.project_id)
            db.execute("INSERT INTO archon_runs (tenant_id,project_id,dispatch_key,bug_id,run_id,state,failure_kind,dispatched_at,event_time) VALUES (%s,%s,'one',%s,'run-old','done',NULL,100,101)", (*scope, bug))
            db.execute("INSERT INTO archon_runs (tenant_id,project_id,dispatch_key,bug_id,run_id,state,failure_kind,dispatched_at,event_time) VALUES (%s,%s,'two',%s,'run-new','failed','quota',102,103)", (*scope, bug))
        run = read_snapshot(registry, bug)['archon_run']
        self.assertEqual((run['run_id'], run['state'], run['failure_kind']), ('run-new', 'failed', 'quota'))

    def test_reads_persisted_issue_mr_ci_and_run_in_scope(self):
        registry = Registry(DSN, 'test', uuid.uuid4().hex)
        bug = registry.occurrence('graylog', 'event', 'signature', observed_at=100)['bug_id']
        registry.merge_request_event('gitlab-project', '7', 'opened', 101)
        registry.link_merge_request(bug, 'gitlab-project', '7', 'test', 'linked')
        registry.axis(bug, 'investigation', 'root_cause_confirmed', 'test', 102, 1,
                      {'reason': 'missing guard', 'evidence': 'stack frame timer.js:42'})
        registry.axis(bug, 'execution', 'failed', 'archon', 103, 1,
                      {'run_id': 'run-1', 'failure_node': 'reproduce-gate', 'kind': 'timeout'})
        with registry.connect() as db:
            scope = (registry.tenant_id, registry.project_id)
            db.execute("INSERT INTO gitlab_issue_links VALUES (%s,%s,'gitlab-project','3',%s,'opened',104)", (*scope, bug))
            db.execute("INSERT INTO gitlab_pipelines VALUES (%s,%s,'gitlab-project','42','7','failed','failed',105,'https://gitlab.invalid/pipeline/42')", scope)
            db.execute("INSERT INTO gitlab_pipelines VALUES (%s,%s,'unrelated','99','7','passed','success',106,NULL)", scope)
        snapshot = read_snapshot(registry, bug)
        self.assertEqual(snapshot['issues'], [{'gitlab_project_id': 'gitlab-project', 'issue_iid': '3', 'state': 'opened'}])
        self.assertEqual(snapshot['merge_requests'][0]['mr_id'], '7')
        self.assertEqual(snapshot['ci']['state'], 'failed')
        self.assertEqual(snapshot['ci']['url'], 'https://gitlab.invalid/pipeline/42')
        self.assertEqual(snapshot['axes']['execution']['run_id'], 'run-1')
        self.assertEqual(snapshot['axes']['execution']['source'], 'archon')
        self.assertTrue(snapshot['axes']['execution']['observed_at'])
        self.assertEqual(snapshot['axes']['investigation']['evidence'], 'stack frame timer.js:42')
        self.assertIsNone(read_snapshot(Registry(DSN, 'different-tenant', registry.project_id), bug))

    def test_axis_metadata_cannot_override_authoritative_state_or_source(self):
        registry = Registry(DSN, 'test', uuid.uuid4().hex)
        bug = registry.occurrence('graylog', 'event', 'signature', observed_at=100)['bug_id']
        registry.axis(bug, 'execution', 'failed', 'archon', 103, 1,
                      {'state': 'done', 'source': 'other', 'observed_at': 'fake', 'kind': 'timeout'})
        axis = read_snapshot(registry, bug)['axes']['execution']
        self.assertEqual((axis['state'], axis['source']), ('failed', 'archon'))
        self.assertNotEqual(axis['observed_at'], 'fake')
    def test_reads_scoped_lifecycle_and_occurrences(self):
        registry = Registry(DSN, 'test', uuid.uuid4().hex)
        bug = registry.occurrence('graylog', 'first', 'signature', observed_at=100)['bug_id']
        registry.axis(bug, 'verification', 'suspected_regression', 'test', 200, 1, {})
        snapshot = read_snapshot(registry, bug)
        self.assertEqual(snapshot['occurrences'], 1)
        self.assertEqual(snapshot['axes']['verification']['state'], 'suspected_regression')
        self.assertEqual(snapshot['first_seen'], snapshot['last_seen'])
        self.assertIsNone(read_snapshot(Registry(DSN, 'other', registry.project_id), bug))
    def test_annotation_evidence_is_not_counted(self):
        registry = Registry(DSN, 'test', uuid.uuid4().hex)
        bug = registry.occurrence('graylog_alert', 'alert', 'signature', observed_at=100)['bug_id']
        snapshot = read_snapshot(registry, bug)
        self.assertEqual(snapshot['occurrences'], 0)

    def test_shuffled_axis_events_replay_in_event_time_order(self):
        registry = Registry(DSN, 'test', uuid.uuid4().hex)
        bug = registry.occurrence('graylog', 'event-replay', 'signature', observed_at=100)['bug_id']
        for state, observed, sequence in [('running', 300, 3), ('queued', 100, 1), ('running', 200, 2)]:
            registry.axis(bug, 'execution', state, 'archon', observed, sequence, {})
        with registry.connect() as db:
            events = db.execute("SELECT state,observed_at,outcome FROM axis_events WHERE tenant_id=%s AND project_id=%s AND bug_id=%s AND axis='execution' ORDER BY observed_at,sequence", ('test', registry.project_id, bug)).fetchall()
        self.assertEqual([(x['state'], x['observed_at'], x['outcome']) for x in events], [('queued', 100, 'stale'), ('running', 200, 'stale'), ('running', 300, 'applied')])
        self.assertEqual(read_snapshot(registry, bug)['axes']['execution']['state'], 'running')
