import hashlib
import json
import os
import unittest
from dataclasses import replace
from verifier import Verifier as BaseVerifier, Request, Principal, Deny
from curve_helper import G, N, mul, tagged

class Verifier(BaseVerifier):
    def __init__(self, *args, **kwargs):
        kwargs.setdefault('rate_limit', lambda request: True)
        kwargs.setdefault('resolve_channel', lambda request: 'channel')
        super().__init__(*args, **kwargs)

NOW = 1700000000
URL = 'https://example.test/bug-registry/item'

def signed(tags=None, when=NOW):
    d = 3
    point = mul(d, G)
    if point[1] & 1: d = N-d
    pub = point[0].to_bytes(32, 'big')
    tags = tags if tags is not None else [['u', URL], ['method', 'POST'], ['payload', hashlib.sha256(b'body').hexdigest()]]
    event = {'pubkey': pub.hex(), 'created_at': when, 'kind': 27235, 'tags': tags, 'content': ''}
    raw = json.dumps([0, event['pubkey'], when, event['kind'], tags, ''], separators=(',', ':')).encode()
    msg = hashlib.sha256(raw).digest(); k = 7
    rpoint = mul(k, G)
    if rpoint[1] & 1: k = N-k
    r = rpoint[0].to_bytes(32, 'big')
    e = int.from_bytes(tagged('BIP0340/challenge', r+pub+msg), 'big') % N
    event.update(id=msg.hex(), sig=(r+((k+e*d)%N).to_bytes(32, 'big')).hex())
    return event

def self_request():
    return Request('POST', URL, b'body', signed())

class IdentityTests(unittest.TestCase):
    def setUp(self):
        self.seen = set()
        self.member = lambda *a: True
        self.consume = self.store
        self.request = Request('POST', URL, b'body', signed())
    def store(self, key, expiry):
        if key in self.seen: return False
        self.seen.add(key); return True
    def check(self, req=None):
        return Verifier('https://example.test', '/bug-registry/', self.member, self.consume, clock=lambda: NOW).verify(req or self.request)
    def test_valid(self): self.assertIsInstance(self.check(), Principal)
    def test_body_tampered(self): self.assertEqual(self.check(replace(self.request, body=b'other')).reason, 'wrong_payload')
    def test_expired_and_future(self):
        for delta in (-61, 61):
            with self.subTest(delta=delta): self.assertEqual(self.check(replace(self.request, event=signed(when=NOW+delta))), Deny('clock_skew', delta))
    def test_wrong_url_and_relay_url(self):
        for url in ('https://example.test/other', 'https://else.test/bug-registry/item'):
            with self.subTest(url=url): self.assertEqual(self.check(replace(self.request, url=url)).reason, 'wrong_url')
    def test_wrong_method(self): self.assertEqual(self.check(replace(self.request, method='GET')).reason, 'wrong_method')
    def test_missing_and_duplicate_tags(self):
        for tags in ([['u', URL], ['method', 'POST']], self.request.event['tags'] + [['payload', 'x']], self.request.event['tags'] + [['u', URL]]):
            with self.subTest(tags=tags): self.assertEqual(self.check(replace(self.request, event=signed(tags))).reason, 'invalid_tags')
    def test_replay(self):
        self.assertIsInstance(self.check(), Principal)
        self.assertEqual(self.check().reason, 'replay')
    def test_non_member(self):
        self.member = lambda *a: False
        self.assertEqual(self.check().reason, 'non_member')
    def test_membership_down(self):
        def down(*a): raise OSError()
        self.member = down
        self.assertEqual(self.check().reason, 'membership_unavailable')
    def test_replay_down(self):
        def down(*a): raise OSError()
        self.consume = down
        self.assertEqual(self.check().reason, 'replay_unavailable')
    def test_signature_tampered(self):
        event = dict(self.request.event, content='changed')
        self.assertEqual(self.check(replace(self.request, event=event)).reason, 'invalid_signature')
    def test_missing_proof(self): self.assertEqual(self.check(replace(self.request, event=None)).reason, 'invalid_event')
    def test_real_client_path(self):
        from pathlib import Path
        event = json.loads((Path(__file__).parent / 'client_event.json').read_text())
        req = Request('POST', URL, b'body', event)
        self.assertIsInstance(self.check(req), Principal)


class Bip340Tests(unittest.TestCase):
    def test_official_vectors_through_coincurve(self):
        import csv
        from pathlib import Path
        from coincurve import PublicKeyXOnly
        path = Path(os.environ.get('BUZZ_SOURCE') or Path(__file__).resolve().parents[2] / 'buzz') / 'mobile/packages/buzz_secp256k1/test/bip340_vectors.csv'
        wanted = {0, 1, 2, 3, 5, 6, 12, 13, 14}
        with path.open(newline='') as stream:
            rows = list(csv.DictReader(stream))
        seen = set()
        for row in rows:
            index = int(row['index'])
            if index not in wanted:
                continue
            seen.add(index)
            try:
                valid = PublicKeyXOnly(bytes.fromhex(row['public key'])).verify(bytes.fromhex(row['signature']), bytes.fromhex(row['message']))
            except ValueError:
                valid = False
            with self.subTest(index=index):
                self.assertEqual(valid, row['verification result'] == 'TRUE')
        self.assertEqual(seen, wanted)

class ReplayTests(unittest.TestCase):
    def test_atomic_replay_and_bounded_purge(self):
        from verifier import SqliteReplay
        store = SqliteReplay(':memory:')
        self.assertTrue(store.consume(('origin','pub','one'), 10))
        self.assertFalse(store.consume(('origin','pub','one'), 10))
        self.assertTrue(store.consume(('origin','pub','two'), 10))
        self.assertEqual(store.purge(11, 1), 1)
        self.assertEqual(store.purge(11, 1), 1)
        self.assertEqual(store.purge(11, 1), 0)

class PathTests(unittest.TestCase):
    def test_ambiguous_paths_are_rejected_even_when_signed(self):
        for path in ('/bug-registry/../admin', '/bug-registry/%2e%2e/admin', '/bug-registry/a\\b'):
            url = 'https://example.test' + path
            tags = [['u', url], ['method', 'POST'], ['payload', hashlib.sha256(b'body').hexdigest()]]
            req = Request('POST', url, b'body', signed(tags))
            verifier = Verifier('https://example.test', '/bug-registry/', lambda *a: True, lambda *a: True, clock=lambda: NOW)
            with self.subTest(path=path): self.assertEqual(verifier.verify(req).reason, 'wrong_url')

class ReviewTests(unittest.TestCase):
    def test_metrics_failure_does_not_change_authorization(self):
        def broken(*args): raise RuntimeError('metrics unavailable')
        v = Verifier('https://example.test', '/bug-registry/', lambda *a: True, lambda *a: True, clock=lambda: NOW, metrics=broken)
        self.assertIsInstance(v.verify(self_request()), Principal)

    def test_stale_proof_is_rejected_before_signature(self):
        from unittest.mock import patch
        req = replace(self_request(), event=signed(when=NOW+61))
        with patch('coincurve.PublicKeyXOnly', side_effect=AssertionError('signature checked')):
            self.assertEqual(self.check_stale(req), Deny('clock_skew', 61))

    def check_stale(self, req):
        return Verifier('https://example.test', '/bug-registry/', lambda *a: True, lambda *a: True, clock=lambda: NOW).verify(req)

    def test_missing_rate_limiter_fails_closed(self):
        v = BaseVerifier('https://example.test', '/bug-registry/', lambda *a: True, lambda *a: True, clock=lambda: NOW, resolve_channel=lambda request: 'channel')
        self.assertEqual(v.verify(Request('POST', URL, b'body', signed())).reason, 'rate_limited')

    def test_authorize_uses_trusted_mapping(self):
        import os, sys
        sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
        import security
        from authorize_adapter import AuthorizeAdapter
        req = Request('POST', URL, b'body', signed())
        channels = []
        v = Verifier('https://example.test', '/bug-registry/', lambda origin, channel, pub: channels.append(channel) or True, lambda *a: True, clock=lambda: NOW, resolve_channel=lambda request: 'trusted-channel')
        adapter = AuthorizeAdapter(v, lambda request: ('tenant', 'project', 'trusted-channel'))
        self.assertIsInstance(security.authorize(adapter, req, 'tenant', 'project'), security.Principal)
        self.assertEqual(channels, ['trusted-channel'])
        self.assertEqual(security.authorize(adapter, req, 'other', 'project').reason, 'forbidden')
        v.membership = lambda *args: False
        self.assertEqual(security.authorize(adapter, req, 'tenant', 'project').reason, 'non_member')
        denial = security.authorize(adapter, replace(req, event=signed(when=NOW+61)), 'tenant', 'project')
        self.assertEqual((denial.reason, denial.delta_s), ('clock_skew', 61))

    def test_saturation_recovers_and_emits_metric(self):
        import threading
        started, release = threading.Event(), threading.Event()
        metrics = []
        def wait(*args):
            started.set()
            release.wait(1)
            return True
        v = Verifier('https://example.test', '/bug-registry/', wait, lambda *a: True, clock=lambda: NOW, membership_timeout=.02, membership_slots=1, metrics=lambda *a: metrics.append(a))
        self.assertEqual(v.verify(self_request()).reason, 'membership_unavailable')
        self.assertTrue(started.is_set())
        self.assertEqual(v.verify(self_request()).reason, 'membership_unavailable')
        self.assertIn(('membership_saturated', 1), metrics)
        release.set()
        import time
        deadline = time.monotonic() + 1
        while not v.slots.acquire(blocking=False):
            self.assertLess(time.monotonic(), deadline)
            time.sleep(.005)
        v.slots.release()
        v.membership = lambda *a: True
        self.assertIsInstance(v.verify(self_request()), Principal)

    def test_purge_succeeds_when_metrics_raise(self):
        from verifier import SqliteReplay
        def broken(*args):
            raise RuntimeError('metrics unavailable')
        store = SqliteReplay(':memory:', metrics=broken)
        store.consume(('o', 'p', 'e'), 1)
        self.assertEqual(store.purge(2), 1)

    def test_purge_emits_metrics(self):
        from verifier import SqliteReplay
        metrics = []
        store = SqliteReplay(':memory:', metrics=lambda *a: metrics.append(a))
        store.consume(('o', 'p', 'e'), 1)
        self.assertEqual(store.purge(2), 1)
        self.assertIn(('purge_rows', 1), metrics)
        self.assertTrue(any(k == 'purge_duration' and v >= 0 for k, v in metrics))

    def test_direct_verifier_uses_server_resolver(self):
        channels = []
        v = Verifier('https://example.test', '/bug-registry/', lambda origin, channel, pub: channels.append(channel) or True, lambda *a: True, clock=lambda: NOW, resolve_channel=lambda request: 'trusted')
        self.assertIsInstance(v.verify(self_request()), Principal)
        self.assertEqual(channels, ['trusted'])

    def test_replay_precedes_membership(self):
        calls = []
        v = Verifier('https://example.test', '/bug-registry/', lambda *a: calls.append(a) or True, lambda *a: False, clock=lambda: NOW)
        self.assertEqual(v.verify(Request('POST', URL, b'body', signed())).reason, 'replay')
        self.assertEqual(calls, [])

    def test_hung_membership_is_bounded(self):
        import time
        def hang(*args): time.sleep(1)
        v = Verifier('https://example.test', '/bug-registry/', hang, lambda *a: True, clock=lambda: NOW, membership_timeout=.03)
        start = time.monotonic()
        self.assertEqual(v.verify(Request('POST', URL, b'body', signed())).reason, 'membership_unavailable')
        self.assertLess(time.monotonic() - start, .5)

    def test_expiry_margin_and_purge_boundary(self):
        from verifier import SqliteReplay
        expiry = []
        v = Verifier('https://example.test', '/bug-registry/', lambda *a: True, lambda key, until: expiry.append(until) or True, clock=lambda: NOW)
        v.verify(Request('POST', URL, b'body', signed()))
        self.assertGreaterEqual(expiry[0], NOW + 120)
        store = SqliteReplay(':memory:')
        store.consume(('o','p','e'), expiry[0])
        self.assertEqual(store.purge(expiry[0]), 0)
        self.assertEqual(store.purge(expiry[0] + 1), 1)

    def test_duplicate_method_extra_tag_and_uppercase_hex(self):
        req = Request('POST', URL, b'body', signed())
        v = Verifier('https://example.test', '/bug-registry/', lambda *a: True, lambda *a: True, clock=lambda: NOW)
        for event in (signed(req.event['tags'] + [['method', 'POST']]), signed([['u', URL, 'extra'], *req.event['tags'][1:]]), dict(req.event, id=req.event['id'].upper()), dict(req.event, pubkey=req.event['pubkey'].upper())):
            with self.subTest(event=event): self.assertIsInstance(v.verify(replace(req, event=event)), Deny)
        self.assertEqual(v.verify(replace(req, url=URL + '?different=1')).reason, 'wrong_url')

if __name__ == '__main__': unittest.main()
