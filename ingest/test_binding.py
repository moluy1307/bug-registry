import unittest
import json
from pathlib import Path
from buzz_binding import parse_thread, bind_alerts

class BindingTests(unittest.TestCase):
    def test_thread_markdown_and_invalid(self):
        self.assertEqual(parse_thread('> Buzz thread: `12345678-1234-1234-1234-123456789abc`'), '12345678-1234-1234-1234-123456789abc')
        with self.assertRaises(ValueError): parse_thread('Buzz thread: `bad`')

    def test_duplicate_binding_picks_earliest_and_checks_author_and_channel(self):
        def event(eid, timestamp, author='app', channel='channel'):
            return {'id': eid, 'created_at': timestamp, 'pubkey': author, 'kind': 9, 'tags': [['h', channel], ['buzz:app-delivery', eid]], 'content': 'https://graylog.invalid/messages/index/message'}
        result = bind_alerts([event('later', 20), event('first', 10), event('other', 1, 'other')], 'app', 'channel', 'graylog.invalid')
        self.assertEqual(result['message']['selected']['event_id'], 'first')
        self.assertEqual(result['message']['duplicate'], True)

    def test_sanitized_alert_capture_and_duplicate(self):
        from sanitize import assert_safe
        fixture=Path(__file__).parent.parent / 'fixtures' / 'buzz-replay' / 'alerts.json'
        if not fixture.exists(): self.skipTest('local Buzz replay fixture unavailable')
        events = json.loads(fixture.read_text(encoding='utf-8'))
        assert_safe(events)
        self.assertEqual(len(events), 49)
        app = events[0]['pubkey']
        channel = next(t[1] for t in events[0]['tags'] if t[0] == 'h')
        groups = bind_alerts(events, app, channel, 'graylog.invalid')
        self.assertEqual(len(groups), 49)
        self.assertTrue(all(not g['duplicate'] for g in groups.values()))
        duplicate = dict(events[0], id='duplicate-test', created_at=events[0]['created_at'] + 1)
        result = bind_alerts(events + [duplicate], app, channel, 'graylog.invalid')
        self.assertEqual(sum(g['duplicate'] for g in result.values()), 1)
        self.assertEqual(next(g for g in result.values() if g['duplicate'])['selected']['event_id'], events[0]['id'])
