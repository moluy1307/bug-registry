"""Served NIP-98 identity: HTTP request -> identity.verifier.Verifier -> security.Principal.

The verifier checks the signed event (kind, URL bound to the configured origin and prefix, method,
body hash, clock skew, signature) and consumes its replay key (origin, pubkey, event_id) in
PostgreSQL. Tenant and project are resolved here, on the server, never from client headers:

- /v1/messages/{channel}/{event}: the channel's stored scope (unbound channel -> empty scope, which
  the server answers with 404);
- /v1/tenants/{t}/projects/{p}/...: the path scope. The server then requires current membership of
  a channel bound to the addressed bug, so a principal of another scope gets the same 404.

Current membership is decided by the server's MembershipAuthority on every route (the path channel
for message lookup, the bug's bound channels otherwise). The identity verifier's own per-channel
hook is therefore handed _membership_checked_by_server, which grants nothing on its own: every
route that serves data asks the authority after this verifier.
"""
import base64
import json
import re
import threading
import time

import psycopg

import security
from identity.verifier import Deny as SignedDeny, Request as SignedRequest, Verifier

MESSAGE_ROUTE = re.compile(r'/v1/messages/([\w-]+)/([\w-]+)')
SCOPED_ROUTE = re.compile(r'/v1/tenants/([\w-]+)/projects/([\w-]+)/')
SCOPE_CHANNEL = 'scope-route'
MAX_PROOF = 8192


def _membership_checked_by_server(origin, channel, pubkey):
    return True


class PgReplay:
    """NIP-98 replay keys in the registry database (table nip98_replay)."""

    def __init__(self, dsn):
        self.dsn = dsn

    def consume(self, key, expiry):
        with psycopg.connect(self.dsn, connect_timeout=5) as db:
            db.execute("SET LOCAL statement_timeout = '2s'")
            return db.execute('INSERT INTO nip98_replay (origin,pubkey,event_id,expires_at) VALUES (%s,%s,%s,%s) ON CONFLICT DO NOTHING RETURNING 1',
                              (*key, float(expiry))).fetchone() is not None

    def purge(self, now=None, limit=1000):
        """Delete at most limit expired keys. Returns the number deleted."""
        if type(limit) is not int or not 1 <= limit <= 1000: raise ValueError('invalid purge limit')
        with psycopg.connect(self.dsn, connect_timeout=5) as db:
            db.execute("SET LOCAL statement_timeout = '5s'")
            return db.execute('''DELETE FROM nip98_replay WHERE ctid IN (SELECT ctid FROM nip98_replay WHERE expires_at < %s LIMIT %s)''',
                              (time.time() if now is None else now, limit)).rowcount


class RateLimiter:
    """Token buckets, global and per claimed pubkey, checked before the signature is verified."""

    def __init__(self, global_rate=50.0, pubkey_rate=5.0, burst=2.0, max_keys=10000, clock=time.monotonic):
        if global_rate <= 0 or pubkey_rate <= 0 or burst < 1 or max_keys < 1: raise ValueError('invalid rate limits')
        self.global_rate, self.pubkey_rate, self.burst, self.max_keys, self.clock = global_rate, pubkey_rate, burst, max_keys, clock
        self.lock = threading.Lock()
        self.buckets = {}

    def _take(self, key, rate, now):
        tokens, stamp = self.buckets.get(key, (rate * self.burst, now))
        tokens = min(rate * self.burst, tokens + (now - stamp) * rate)
        if tokens < 1:
            self.buckets[key] = (tokens, now)
            return False
        self.buckets[key] = (tokens - 1, now)
        return True

    def __call__(self, request):
        event = request.event if isinstance(request.event, dict) else {}
        pubkey = event.get('pubkey') if isinstance(event.get('pubkey'), str) else ''
        with self.lock:
            now = self.clock()
            if len(self.buckets) > self.max_keys:
                self.buckets = {k: v for k, v in self.buckets.items() if now - v[1] < 60}
            return self._take(('global',), self.global_rate, now) and self._take(('pubkey', pubkey), self.pubkey_rate, now)


class ServedVerifier:
    """verify(handler) -> security.Principal | security.Deny, for server.make_server."""

    def __init__(self, dsn, origin, prefix='/bug-registry/', rate_limit=None, replay=None, clock=time.time, resolve_channel=None):
        if not prefix.startswith('/') or not prefix.endswith('/'): raise ValueError('prefix must start and end with /')
        self.dsn, self.origin, self.prefix = dsn, origin, prefix
        self.replay = replay or PgReplay(dsn)
        self._resolve = resolve_channel
        self.inner = Verifier(origin, prefix, _membership_checked_by_server, self.replay.consume, clock=clock,
                              rate_limit=rate_limit or RateLimiter(), resolve_channel=self._channel)

    @staticmethod
    def _channel(request):
        path = request.url.split('?', 1)[0]
        match = MESSAGE_ROUTE.search(path)
        return match.group(1) if match else SCOPE_CHANNEL

    def _scope_of_channel(self, channel):
        if self._resolve is not None: return self._resolve(self.dsn, channel)
        from registry import resolve_channel
        return resolve_channel(self.dsn, channel)

    def verify(self, handler):
        header = handler.headers.get_all('Authorization') or []
        if len(header) != 1 or not header[0].startswith('Nostr ') or len(header[0]) > MAX_PROOF:
            return security.Deny('invalid_event')
        try:
            event = json.loads(base64.b64decode(header[0][6:], validate=True))
        except ValueError:
            return security.Deny('invalid_event')
        try:
            body = handler.body() if handler.command == 'POST' else b''
        except ValueError:
            return security.Deny('invalid_event')
        url = self.origin + self.prefix.rstrip('/') + handler.path
        identity = self.inner.verify(SignedRequest(handler.command, url, body, event))
        if isinstance(identity, SignedDeny):
            return security.Deny(identity.reason, delta_s=identity.delta)
        message = MESSAGE_ROUTE.fullmatch(handler.path)
        if message:
            try:
                scope = self._scope_of_channel(message.group(1))
            except psycopg.Error:
                return security.Deny('resource_unavailable')
            tenant, project = scope if scope else ('', '')
            return security.Principal(tenant, project, identity.pubkey)
        scoped = SCOPED_ROUTE.match(handler.path)
        if not scoped: return security.Deny('resource_unavailable')
        return security.Principal(scoped.group(1), scoped.group(2), identity.pubkey)
