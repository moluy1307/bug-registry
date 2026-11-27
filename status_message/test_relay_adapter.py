import json
import os
import socket
import threading
import time
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tests' / 'buzz_relay'))
from harness import seed_fixture, start_relay, teardown_relay
from nostr_bot import NostrBotClient, fetch_effective_edit, sign_event
from status_message.relay_adapter import make_poster, RetryableRelayError


class RelayAdapterTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        start_relay()
        cls.relay = seed_fixture()

    @classmethod
    def tearDownClass(cls):
        teardown_relay()

    def test_reply_retry_edit_and_effective_edit(self):
        r = self.relay
        root = r.post_app_alert('fixture alert')['event_id']
        poster = make_poster(r.ws_url, r.bot_secret.hex())
        event_id, signed = poster.prepare(r.channel_id, root, 'first', timeout=5)
        event = json.loads(signed)
        self.assertEqual(event['id'], event_id)
        self.assertIn(['e', root, '', 'reply'], event['tags'])
        self.assertFalse(any(tag[0] == 'p' for tag in event['tags']))
        poster.send(signed, timeout=5)
        poster.send(signed, timeout=5)
        fetched = poster.fetch(event_id, timeout=5)
        self.assertEqual(fetched['id'], event_id)
        with NostrBotClient(r.ws_url, r.bot_secret) as observer:
            observer.authenticate()
            self.assertEqual(len(observer.fetch_by_id(r.channel_id, event_id)), 1)
        restarted = make_poster(r.ws_url, r.bot_secret.hex())
        self.assertEqual(restarted.fetch(r.channel_id, event_id, timeout=5)['id'], event_id)
        poster.edit(r.channel_id, event_id, 'second', timeout=5)
        status, result = fetch_effective_edit(r.http_origin, r.member_secret, r.channel_id, event_id)
        self.assertEqual(status, 200)
        self.assertEqual(result['edit']['content'], 'second')
        self.assertFalse(any(tag[0] == 'p' for tag in result['edit']['tags']))

    def test_z_rate_limited_is_retryable(self):
        r = self.relay
        root = r.post_app_alert('fixture rate alert')['event_id']
        with NostrBotClient(r.ws_url, r.bot_secret) as client:
            client.authenticate()
            for i in range(100):
                event = sign_event(r.bot_secret, 9, str(i), [['h', r.channel_id], ['e', root, '', 'reply']])
                ok, message = client.publish(event)
                if not ok and 'rate-limited' in message.lower():
                    break
            else:
                self.fail('relay did not rate limit burst')
        poster = make_poster(r.ws_url, r.bot_secret.hex())
        _, signed = poster.prepare(r.channel_id, root, 'limited', timeout=5)
        with self.assertRaises(RetryableRelayError):
            poster.send(signed, timeout=5)

    def test_stalled_handshake_obeys_deadline(self):
        listener = socket.socket()
        listener.bind(('127.0.0.1', 56690))
        listener.listen(1)
        stopped = threading.Event()
        def serve():
            conn, _ = listener.accept()
            with conn:
                stopped.wait(2)
        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            poster = make_poster('ws://127.0.0.1:56690', self.relay.bot_secret.hex())
            _, signed = poster.prepare(self.relay.channel_id, '0' * 64, 'x', timeout=1)
            start = time.monotonic()
            with self.assertRaises(TimeoutError):
                poster.send(signed, timeout=0.2)
            self.assertLess(time.monotonic() - start, 1.5)
        finally:
            stopped.set()
            listener.close()
            thread.join(2)

    def test_deadline(self):
        poster = make_poster(self.relay.ws_url, self.relay.bot_secret.hex())
        with self.assertRaises(TimeoutError):
            poster.prepare(self.relay.channel_id, '0' * 64, 'x', timeout=0)

if __name__ == '__main__':
    unittest.main()
