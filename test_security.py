import hashlib
import hmac
import unittest
from security import authenticate_webhook, authorize, Principal, Deny

class Verifier:
    def __init__(self, result): self.result = result
    def verify(self, request):
        if isinstance(self.result, Exception): raise self.result
        return self.result

class SecurityTests(unittest.TestCase):
    def test_signature_and_timestamp(self):
        body = b'{"x":1}'
        sig = hmac.new(b'fake-secret', b'1000.' + body, hashlib.sha256).hexdigest()
        self.assertTrue(authenticate_webhook('fake-secret', '1000', body, sig, now=1000))
        self.assertFalse(authenticate_webhook('fake-secret', '1000', body, 'bad', now=1000))
        self.assertFalse(authenticate_webhook('fake-secret', '1000', body, sig, now=1400))
        self.assertFalse(authenticate_webhook('', '1000', body, sig, now=1000))

    def test_unavailable_and_wrong_scope_fail_closed(self):
        self.assertIsInstance(authorize(None, {}, 'a', 'p'), Deny)
        self.assertIsInstance(authorize(Verifier(Principal('b', 'p', 'actor')), {}, 'a', 'p'), Deny)
        self.assertIsInstance(authorize(Verifier(RuntimeError('offline')), {}, 'a', 'p'), Deny)
        self.assertIsInstance(authorize(Verifier(Principal('a','p','actor')), {}, 'a','p'), Principal)

