import base64
import hashlib
import json
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from membership_http import MembershipClient
from verifier import Principal, Request, Verifier

ORIGIN = 'http://127.0.0.1:56198'
PATH = '/channel-membership/check'


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers['Content-Length']))
        event = json.loads(base64.b64decode(self.headers['Authorization'].split(' ', 1)[1]))
        verifier = Verifier(ORIGIN, '/channel-membership/', lambda *a: True,
                            lambda *a: True, rate_limit=lambda req: True,
                            resolve_channel=lambda req: 'service')
        if not isinstance(verifier.verify(Request('POST', ORIGIN + PATH, body, event)), Principal):
            self.send_error(401)
            return
        channel = json.loads(body)['channel']
        if channel == 'hung':
            time.sleep(.3)
            return
        response = json.dumps({'member': channel == 'member'}).encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(response)))
        self.end_headers()
        self.wfile.write(response)

    def log_message(self, *args):
        pass


class MembershipHttpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(('127.0.0.1', 56198), Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def client(self):
        return MembershipClient(ORIGIN, '127.0.0.1', .05, bytes.fromhex('00' * 31 + '03'))

    def test_plaintext_requires_loopback_destination(self):
        with self.assertRaises(ValueError):
            MembershipClient('http://example.test:56198', '8.8.8.8', .1, bytes.fromhex('00' * 31 + '03'))

    def test_signed_member_and_nonmember(self):
        client = self.client()
        self.assertTrue(client(ORIGIN, 'member', 'a' * 64))
        self.assertFalse(client(ORIGIN, 'removed', 'a' * 64))

    def test_hung_and_wrong_origin_fail_closed(self):
        client = self.client()
        start = time.monotonic()
        self.assertIsNone(client(ORIGIN, 'hung', 'a' * 64))
        self.assertLess(time.monotonic() - start, .2)
        self.assertIsNone(client('http://127.0.0.1:56199', 'member', 'a' * 64))

    def test_verifier_rejects_longer_socket_timeout(self):
        with self.assertRaises(ValueError):
            Verifier(ORIGIN, '/channel-membership/', self.client(), lambda *a: True,
                     membership_timeout=.01, resolve_channel=lambda req: 'channel')

    def test_hung_socket_releases_verifier_slot(self):
        from test_verifier import signed, NOW
        url = ORIGIN + '/bug-registry/item'
        tags = [['u', url], ['method', 'POST'],
                ['payload', hashlib.sha256(b'body').hexdigest()]]
        request = Request('POST', url, b'body', signed(tags))
        verifier = Verifier(ORIGIN, '/bug-registry/', self.client(),
                            lambda *a: True, clock=lambda: NOW, membership_timeout=.1,
                            membership_slots=1, rate_limit=lambda req: True,
                            resolve_channel=lambda req: 'hung')
        self.assertEqual(verifier.verify(request).reason, 'membership_unavailable')
        deadline = time.monotonic() + .3
        while not verifier.slots.acquire(blocking=False):
            self.assertLess(time.monotonic(), deadline)
            time.sleep(.005)
        verifier.slots.release()


if __name__ == '__main__':
    unittest.main()
