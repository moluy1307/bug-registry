"""Nostr relay poster for status messages."""
from __future__ import annotations

import base64
import hashlib
import json
import math
import os
import queue
import socket
import ssl
import struct
import threading
import time
from urllib.parse import urlsplit

from coincurve import PrivateKey, PublicKeyXOnly


class RetryableRelayError(Exception):
    """Temporary relay rejection; the caller must retry without dead-lettering."""


def _sign(secret, kind, content, tags):
    pub = PublicKeyXOnly.from_secret(secret).format().hex()
    created = int(time.time())
    raw = json.dumps([0, pub, created, kind, tags, content], ensure_ascii=False, separators=(',', ':')).encode()
    digest = hashlib.sha256(raw).digest()
    return dict(id=digest.hex(), pubkey=pub, created_at=created, kind=kind, tags=tags,
                content=content, sig=PrivateKey(secret).sign_schnorr(digest).hex())


def _remaining(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError('relay deadline exceeded')
    return remaining


def _resolve(host, port, deadline):
    result = queue.Queue(maxsize=1)
    def lookup():
        try:
            result.put((socket.getaddrinfo(host, port, type=socket.SOCK_STREAM), None))
        except Exception as exc:
            result.put((None, exc))
    threading.Thread(target=lookup, daemon=True).start()
    try:
        addresses, error = result.get(timeout=_remaining(deadline))
    except queue.Empty:
        raise TimeoutError('relay DNS deadline exceeded') from None
    if error:
        raise error
    return addresses


class _WebSocket:
    def __init__(self, url, deadline):
        parsed = urlsplit(url)
        if parsed.scheme not in ('ws', 'wss') or not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
            raise ValueError('invalid relay URL')
        host, port = parsed.hostname, parsed.port or (443 if parsed.scheme == 'wss' else 80)
        self.deadline, self.buf, self.sock = deadline, bytearray(), None
        last_error = None
        for family, kind, proto, _, address in _resolve(host, port, deadline):
            sock = socket.socket(family, kind, proto)
            try:
                sock.settimeout(_remaining(deadline))
                sock.connect(address)
                self.sock = sock
                break
            except OSError as exc:
                last_error = exc
                sock.close()
        if self.sock is None:
            raise last_error or ConnectionError('relay resolution failed')
        try:
            if parsed.scheme == 'wss':
                self.sock.settimeout(_remaining(deadline))
                self.sock = ssl.create_default_context().wrap_socket(self.sock, server_hostname=host)
            key = base64.b64encode(os.urandom(16)).decode('ascii')
            path = parsed.path or '/'
            if parsed.query:
                path += '?' + parsed.query
            authority = f'[{host}]' if ':' in host else host
            request = (f'GET {path} HTTP/1.1\r\nHost: {authority}:{port}\r\nUpgrade: websocket\r\n'
                       f'Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n').encode('ascii')
            self._send(request)
            while b'\r\n\r\n' not in self.buf:
                if len(self.buf) > 16384:
                    raise ConnectionError('oversized websocket handshake')
                self._read_more()
            end = self.buf.index(b'\r\n\r\n') + 4
            lines = bytes(self.buf[:end]).split(b'\r\n')
            del self.buf[:end]
            headers = {}
            for line in lines[1:]:
                if b':' in line:
                    name, value = line.split(b':', 1)
                    headers[name.strip().lower()] = value.strip()
            accept = base64.b64encode(hashlib.sha1((key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest())
            if not lines[0].startswith(b'HTTP/1.1 101 ') or headers.get(b'sec-websocket-accept') != accept:
                raise ConnectionError('invalid websocket handshake')
        except BaseException:
            self.close()
            raise

    def _send(self, data):
        self.sock.settimeout(_remaining(self.deadline))
        self.sock.sendall(data)
        _remaining(self.deadline)

    def _read_more(self):
        self.sock.settimeout(_remaining(self.deadline))
        chunk = self.sock.recv(65536)
        if not chunk:
            raise ConnectionError('relay closed connection')
        self.buf.extend(chunk)

    def _read(self, size):
        while len(self.buf) < size:
            self._read_more()
        data = bytes(self.buf[:size])
        del self.buf[:size]
        return data

    def send(self, payload, opcode=1):
        payload = payload.encode('utf-8') if isinstance(payload, str) else payload
        n = len(payload)
        header = bytes([0x80 | opcode])
        header += bytes([0x80 | n]) if n < 126 else (bytes([0xfe]) + struct.pack('!H', n) if n < 65536 else bytes([0xff]) + struct.pack('!Q', n))
        mask = os.urandom(4)
        self._send(header + mask + bytes(value ^ mask[i % 4] for i, value in enumerate(payload)))

    def receive(self):
        while True:
            first, second = self._read(2)
            length = second & 127
            if length == 126:
                length = struct.unpack('!H', self._read(2))[0]
            elif length == 127:
                length = struct.unpack('!Q', self._read(8))[0]
            if length > 2 * 1024 * 1024 or second & 128 or not first & 128:
                raise ConnectionError('invalid websocket frame')
            payload = self._read(length)
            opcode = first & 15
            if opcode == 8:
                raise ConnectionError('relay closed websocket')
            if opcode == 9:
                self.send(payload, 10)
            elif opcode == 1:
                return json.loads(payload)

    def close(self):
        if self.sock is not None:
            self.sock.close()


_bucket_guard = threading.Lock()
_buckets = {}


class _Bucket:
    def __init__(self, burst):
        self.lock = threading.Lock()
        self.tokens = float(burst)
        self.last = time.monotonic()
        self.backoff = 0.0


class RelayPoster:
    def __init__(self, url, secret, deadline=5.0, rate=1.0, burst=10):
        self.url, self.secret = url, bytes.fromhex(secret) if isinstance(secret, str) else secret
        PrivateKey(self.secret)
        if not all(math.isfinite(x) and x > 0 for x in (deadline, rate, burst)):
            raise ValueError('invalid relay limits')
        self.deadline, self.rate, self.burst = deadline, rate, burst
        with _bucket_guard:
            self._bucket = _buckets.setdefault(hashlib.sha256(self.secret).digest(), _Bucket(burst))
        self._lock, self._channels = threading.Lock(), {}

    def _deadline(self, timeout):
        if not math.isfinite(timeout) or timeout <= 0:
            raise TimeoutError('relay deadline exceeded')
        return time.monotonic() + min(self.deadline, timeout)

    def _limit(self, deadline):
        while True:
            with self._bucket.lock:
                now = time.monotonic()
                self._bucket.tokens = min(self.burst, self._bucket.tokens + (now - self._bucket.last) * self.rate)
                self._bucket.last = now
                wait = max(self._bucket.backoff - now, (1 - self._bucket.tokens) / self.rate)
                if wait <= 0:
                    self._bucket.tokens -= 1
                    return
            if wait >= _remaining(deadline):
                raise RetryableRelayError('relay rate limit wait exceeds deadline')
            time.sleep(wait)

    def _connect(self, deadline):
        ws = _WebSocket(self.url, deadline)
        try:
            while True:
                msg = ws.receive()
                if isinstance(msg, list) and len(msg) >= 2 and msg[0] == 'AUTH':
                    event = _sign(self.secret, 22242, '', [['relay', self.url], ['challenge', msg[1]]])
                    ws.send(json.dumps(['AUTH', event], separators=(',', ':')))
                    self._ok(ws, event['id'])
                    return ws
        except BaseException:
            ws.close()
            raise

    def _ok(self, ws, event_id):
        while True:
            msg = ws.receive()
            if isinstance(msg, list) and len(msg) >= 4 and msg[0] == 'OK' and msg[1] == event_id:
                if msg[2]:
                    return
                if 'rate-limited' in str(msg[3]).lower():
                    with self._bucket.lock:
                        self._bucket.backoff = max(self._bucket.backoff, time.monotonic() + 60)
                    raise RetryableRelayError('relay rate-limited')
                raise ValueError('relay rejected event: ' + str(msg[3]))

    def prepare(self, channel, root, content, *, timeout):
        deadline = self._deadline(timeout)
        event = _sign(self.secret, 9, content, [['h', channel], ['e', root, '', 'reply']])
        _remaining(deadline)
        with self._lock:
            self._channels[event['id']] = channel
        return event['id'], json.dumps(event, ensure_ascii=False, separators=(',', ':')).encode()

    def send(self, serialized, *, timeout):
        deadline = self._deadline(timeout)
        event = json.loads(serialized)
        self._limit(deadline)
        ws = self._connect(deadline)
        try:
            ws.send('["EVENT",' + serialized.decode('utf-8') + ']')
            self._ok(ws, event['id'])
        finally:
            ws.close()
        with self._lock:
            self._channels[event['id']] = next(tag[1] for tag in event['tags'] if tag[0] == 'h')

    def fetch(self, event_id, scoped_event_id=None, *, timeout):
        deadline = self._deadline(timeout)
        if scoped_event_id is not None:
            channel, event_id = event_id, scoped_event_id
        else:
            with self._lock:
                channel = self._channels.get(event_id)
        if not channel:
            raise ValueError('channel required for scoped fetch')
        ws = self._connect(deadline)
        try:
            ws.send(json.dumps(['REQ', 'status', {'ids': [event_id], '#h': [channel]}], separators=(',', ':')))
            found = None
            while True:
                msg = ws.receive()
                if isinstance(msg, list) and len(msg) >= 2 and msg[1] == 'status':
                    if msg[0] == 'EVENT' and len(msg) >= 3:
                        found = msg[2]
                    elif msg[0] == 'EOSE':
                        return found
                    elif msg[0] == 'CLOSED':
                        raise ConnectionError('relay closed subscription')
        finally:
            ws.close()

    def edit(self, channel, event_id, content, *, timeout):
        deadline = self._deadline(timeout)
        event = _sign(self.secret, 40003, content, [['h', channel], ['e', event_id]])
        serialized = json.dumps(event, ensure_ascii=False, separators=(',', ':')).encode()
        self.send(serialized, timeout=_remaining(deadline))


def make_poster(settings, bot_secret_key=None):
    """Build a poster from worker settings or the current two-argument factory interface."""
    if bot_secret_key is not None:
        return RelayPoster(settings, bot_secret_key)
    return RelayPoster(settings.relay_url, settings.bot_secret_key,
                       getattr(settings, 'relay_deadline', 5.0), getattr(settings, 'relay_rate', 1.0),
                       getattr(settings, 'relay_burst', 10))
