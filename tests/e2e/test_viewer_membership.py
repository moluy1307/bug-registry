"""Viewer membership fails closed when proof or relay is unavailable."""
import base64
import hashlib
import json
import time
import unittest
import uuid
from email.message import Message
from unittest.mock import patch

from identity.viewer_membership import ViewerMembership, query_body
from membership import DENY, UNAVAILABLE
from tests.support import TestKey


class ViewerMembershipTests(unittest.TestCase):
    def setUp(self):
        self.key = TestKey()
        self.authority = ViewerMembership('http://127.0.0.1:9', self.key.pubkey, .2)

    def proof(self):
        tags = [['u', self.authority.origin + '/query'], ['method', 'POST'],
                ['payload', hashlib.sha256(query_body(self.key.pubkey)).hexdigest()], ['nonce', uuid.uuid4().hex]]
        event = {'pubkey': self.key.pubkey, 'created_at': int(time.time()), 'kind': 27235,
                 'tags': tags, 'content': ''}
        canonical = json.dumps([0, event['pubkey'], event['created_at'], event['kind'], tags, ''], separators=(',', ':')).encode()
        digest = hashlib.sha256(canonical).digest()
        event.update(id=digest.hex(), sig=self.key.private.sign_schnorr(digest).hex())
        headers = Message()
        headers['X-Buzz-Membership-Proof'] = 'Nostr ' + base64.b64encode(json.dumps(event).encode()).decode()
        return headers

    def test_missing_or_different_identity_is_denied(self):
        self.assertEqual(self.authority.member_with_proof(self.key.pubkey, 'channel', Message()), DENY)
        self.assertEqual(self.authority.member_with_proof('0' * 64, 'channel', self.proof()), DENY)

    def test_unreachable_relay_is_unavailable(self):
        self.assertEqual(self.authority.member_with_proof(self.key.pubkey, 'channel', self.proof()), UNAVAILABLE)

    def test_stalled_relay_is_bounded(self):
        class Slow:
            def open(self, *args, **kwargs):
                time.sleep(.6)
                raise OSError('down')
        with patch('identity.viewer_membership.urllib.request.build_opener', return_value=Slow()):
            start = time.monotonic()
            self.assertEqual(self.authority.member_with_proof(self.key.pubkey, 'channel', self.proof()), UNAVAILABLE)
            self.assertLess(time.monotonic() - start, .5)

    def test_malformed_and_plaintext_remote_origin_are_rejected(self):
        for origin in ('http://example.org', 'https://user:pass@example.org', 'https://example.org/path'):
            with self.subTest(origin=origin):
                with self.assertRaises(ValueError): ViewerMembership(origin, self.key.pubkey)

    def test_runtime_requires_pinned_key_and_uses_gui_origin(self):
        from server import build_runtime_from_env
        settings = {'REGISTRY_RELAY_ORIGIN': 'http://127.0.0.1:9', 'REGISTRY_MEMBERSHIP_MODE': 'viewer',
                    'REGISTRY_GUI_PUBLIC_ORIGIN': 'http://127.0.0.1:10', 'REGISTRY_RELAY_PUBKEY': self.key.pubkey}
        verifier, authority = build_runtime_from_env(settings, dsn='postgresql://fixture')
        self.assertEqual(verifier.origin, 'http://127.0.0.1:10')
        self.assertIsInstance(authority, ViewerMembership)
        with self.assertRaises(ValueError): build_runtime_from_env(dict(settings, REGISTRY_RELAY_PUBKEY=''), dsn='postgresql://fixture')


if __name__ == '__main__':
    unittest.main()
