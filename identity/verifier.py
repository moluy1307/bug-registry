"""NIP-98 verification; membership and atomic replay storage are injected."""
import hashlib
import json
import time
import threading
import queue
from dataclasses import dataclass
from urllib.parse import urlsplit

@dataclass(frozen=True)
class Request:
    method: str
    url: str
    body: bytes
    event: dict | None

@dataclass(frozen=True)
class Principal:
    pubkey: str
    channel: str

@dataclass(frozen=True)
class Deny:
    reason: str
    delta: int | None = None

class Verifier:
    """Verify requests. The required rate limiter must key on client address or
    connection, not pubkey: arbitrary fresh keys must share the same budget.
    Membership clients must enforce their own HTTP/socket deadline at or below
    membership_timeout; the worker deadline alone cannot cancel a callable.
    """
    def __init__(self, origin, prefix, membership, consume, clock=time.time, membership_timeout=1.0, rate_limit=None, metrics=None, membership_slots=16, *, resolve_channel):
        parsed = urlsplit(origin)
        if parsed.scheme not in ('http', 'https') or not parsed.netloc or parsed.path or parsed.query or parsed.fragment or not prefix.startswith('/') or not prefix.endswith('/'):
            raise ValueError('invalid configured origin or prefix')
        self.origin, self.prefix, self.membership, self.consume, self.clock = origin, prefix, membership, consume, clock
        self.resolve_channel = resolve_channel
        self.membership_timeout = membership_timeout
        self.rate_limit = rate_limit
        self.metrics = metrics or (lambda *args: None)
        if membership_timeout <= 0 or type(membership_slots) is not int or membership_slots < 1: raise ValueError('invalid membership bounds')
        if getattr(membership, 'timeout', membership_timeout) > membership_timeout: raise ValueError('membership socket timeout exceeds verifier deadline')
        self.slots = threading.BoundedSemaphore(membership_slots)

    def _metric(self, *args):
        try: self.metrics(*args)
        except Exception: pass

    def verify(self, request):
        result = self._verify(request)
        if isinstance(result, Deny): self._metric('deny', result.reason)
        return result

    def _verify(self, request):
        try:
            if self.rate_limit is None or not self.rate_limit(request): return Deny('rate_limited')
            event = request.event
            if not isinstance(event, dict): return Deny('invalid_event')
            if type(event['created_at']) is not int or type(event['kind']) is not int or event['kind'] != 27235 or not isinstance(event['content'], str): return Deny('invalid_event')
            pub = bytes.fromhex(event['pubkey']); event_id = bytes.fromhex(event['id']); sig = bytes.fromhex(event['sig'])
            if event['pubkey'] != pub.hex() or event['id'] != event_id.hex() or event['sig'] != sig.hex(): return Deny('invalid_event')
            tags = event['tags']
            if not isinstance(tags, list) or any(not isinstance(t, list) or not t or any(not isinstance(x, str) for x in t) for t in tags): return Deny('invalid_event')
            canonical = json.dumps([0, event['pubkey'], event['created_at'], event['kind'], tags, event['content']], ensure_ascii=False, separators=(',', ':')).encode('utf-8')
            delta = event['created_at'] - int(self.clock())
            values = {}
            for key in ('u', 'method', 'payload'):
                matched = [t for t in tags if t[0] == key]
                if len(matched) != 1 or len(matched[0]) != 2: return Deny('invalid_tags')
                values[key] = matched[0][1]
            target = urlsplit(request.url)
            if target.scheme+'://'+target.netloc != self.origin or not target.path.startswith(self.prefix) or target.fragment or '%' in target.path or '\\' in target.path or any(part in ('.', '..') for part in target.path.split('/')) or values['u'] != request.url: return Deny('wrong_url')
            if values['method'] != request.method: return Deny('wrong_method')
            if values['payload'] != hashlib.sha256(request.body).hexdigest(): return Deny('wrong_payload')
            if abs(delta) > 60:
                self._metric('clock_skew', delta)
                return Deny('clock_skew', delta)
            if hashlib.sha256(canonical).digest() != event_id: return Deny('invalid_signature')
            try:
                from coincurve import PublicKeyXOnly
                valid = PublicKeyXOnly(pub).verify(sig, event_id)
            except (ImportError, ValueError): return Deny('invalid_signature')
            if not valid: return Deny('invalid_signature')
            try:
                consumed = self.consume((self.origin, event['pubkey'], event['id']), event['created_at'] + 120)
            except Exception: return Deny('replay_unavailable')
            if consumed is not True:
                self._metric('replay', 1)
                return Deny('replay')
            try:
                channel = self.resolve_channel(request)
            except Exception:
                return Deny('resource_unavailable')
            if not isinstance(channel, str) or not channel: return Deny('resource_unavailable')
            if not self.slots.acquire(blocking=False):
                self._metric('membership_saturated', 1)
                return Deny('membership_unavailable')
            result = queue.Queue(maxsize=1)
            def lookup():
                try: result.put(self.membership(self.origin, channel, event['pubkey']))
                except Exception: result.put(None)
                finally: self.slots.release()
            start = time.monotonic()
            threading.Thread(target=lookup, daemon=True).start()
            try:
                member = result.get(timeout=self.membership_timeout)
            except queue.Empty:
                self._metric('membership_timeout', 1)
                return Deny('membership_unavailable')
            finally: self._metric('membership_latency', time.monotonic() - start)
            if member is None: return Deny('membership_unavailable')
            if member is not True: return Deny('non_member')
            return Principal(event['pubkey'], channel)
        except (KeyError, TypeError, ValueError, OverflowError): return Deny('invalid_event')

class SqliteReplay:
    """Local single-database proof store; run purge periodically with a bounded limit."""
    def __init__(self, path, metrics=None):
        self.metrics = metrics or (lambda *args: None)
        import sqlite3
        self.db = sqlite3.connect(path)
        self.db.execute('CREATE TABLE IF NOT EXISTS replay (origin TEXT NOT NULL, pubkey TEXT NOT NULL, event_id TEXT NOT NULL, expires INTEGER NOT NULL, PRIMARY KEY(origin,pubkey,event_id))')
        self.db.commit()

    def consume(self, key, expiry):
        with self.db:
            result = self.db.execute('INSERT OR IGNORE INTO replay VALUES (?, ?, ?, ?)', (*key, expiry))
        return result.rowcount == 1

    def _metric(self, *args):
        try: self.metrics(*args)
        except Exception: pass

    def purge(self, now, limit=1000):
        if type(limit) is not int or not 1 <= limit <= 1000: raise ValueError('invalid purge limit')
        start = time.monotonic()
        try:
            with self.db:
                result = self.db.execute('DELETE FROM replay WHERE rowid IN (SELECT rowid FROM replay WHERE expires < ? LIMIT ?)', (now, limit))
            self._metric('purge_rows', result.rowcount)
            return result.rowcount
        finally:
            self._metric('purge_duration', time.monotonic() - start)

