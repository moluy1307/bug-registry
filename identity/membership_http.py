"""Bounded, service-signed current-membership lookup over HTTP or TLS."""
import base64
import hashlib
import ipaddress
import json
import secrets
import socket
import ssl
import time
from urllib.parse import urlsplit

from coincurve import PrivateKey, PublicKeyXOnly


class MembershipClient:
    """Resolve the relay address out of band to avoid unbounded DNS in a worker."""
    path = '/channel-membership/check'

    def __init__(self, origin, address, timeout, private_key):
        parsed = urlsplit(origin)
        if (parsed.scheme not in ('http', 'https') or not parsed.hostname or
                parsed.username or parsed.password or parsed.path or parsed.query or
                parsed.fragment or timeout <= 0):
            raise ValueError('invalid relay origin or timeout')
        resolved_address = ipaddress.ip_address(address)
        if parsed.scheme == "http" and not resolved_address.is_loopback:
            raise ValueError("plaintext relay must use a loopback address")
        self.origin, self.address, self.timeout = origin, address, timeout
        self.parsed = parsed
        self.private_key = PrivateKey(private_key)
        self.pubkey = PublicKeyXOnly.from_secret(private_key).format().hex()

    def __call__(self, origin, channel, pubkey):
        if origin != self.origin:
            return None
        try:
            return self._request(channel, pubkey)
        except (OSError, ValueError, TypeError, UnicodeError, OverflowError):
            return None

    def _request(self, channel, pubkey):
        body = json.dumps({'channel': channel, 'pubkey': pubkey}, separators=(',', ':')).encode()
        if len(body) > 1024:
            return None
        tags = [['u', self.origin + self.path], ['method', 'POST'],
                ['payload', hashlib.sha256(body).hexdigest()], ['nonce', secrets.token_hex(16)]]
        event = {'pubkey': self.pubkey, 'created_at': int(time.time()), 'kind': 27235,
                 'tags': tags, 'content': ''}
        serialized = json.dumps([0, self.pubkey, event['created_at'], 27235, tags, ''],
                                ensure_ascii=False, separators=(',', ':')).encode()
        digest = hashlib.sha256(serialized).digest()
        event.update(id=digest.hex(), sig=self.private_key.sign_schnorr(digest).hex())
        proof = base64.b64encode(json.dumps(event, separators=(',', ':')).encode()).decode()
        request = (f'POST {self.path} HTTP/1.1\r\nHost: {self.parsed.netloc}\r\n'
                   f'Authorization: Nostr {proof}\r\nContent-Type: application/json\r\n'
                   f'Content-Length: {len(body)}\r\nConnection: close\r\n\r\n').encode() + body
        deadline = time.monotonic() + self.timeout

        def remaining():
            value = deadline - time.monotonic()
            if value <= 0:
                raise TimeoutError()
            return value

        port = self.parsed.port or (443 if self.parsed.scheme == 'https' else 80)
        with socket.create_connection((self.address, port), timeout=remaining()) as raw:
            if self.parsed.scheme == 'https':
                raw.settimeout(remaining())
                conn = ssl.create_default_context().wrap_socket(raw, server_hostname=self.parsed.hostname)
            else:
                conn = raw
            try:
                conn.settimeout(remaining())
                conn.sendall(request)
                data = b''
                while b'\r\n\r\n' not in data:
                    conn.settimeout(remaining())
                    part = conn.recv(1)
                    if not part or len(data) >= 8192:
                        return None
                    data += part
                header, payload = data.split(b'\r\n\r\n', 1)
                lines = header.split(b'\r\n')
                if not lines[0].startswith((b'HTTP/1.1 200 ', b'HTTP/1.0 200 ')):
                    return None
                lengths = [line.split(b':', 1)[1].strip() for line in lines[1:]
                           if line.lower().startswith(b'content-length:')]
                if len(lengths) != 1 or not lengths[0].isdigit():
                    return None
                length = int(lengths[0])
                if length > 1024:
                    return None
                while len(payload) < length:
                    conn.settimeout(remaining())
                    part = conn.recv(length - len(payload))
                    if not part:
                        return None
                    payload += part
                result = json.loads(payload)
                return result['member'] if type(result) is dict and type(result.get('member')) is bool else None
            finally:
                if conn is not raw:
                    conn.close()
