"""Viewer-signed, relay-verified current channel membership for GUI reads.

The caller supplies a fresh NIP-98 proof for the exact relay snapshot query.
The relay checks the user's proof and signs the response. Never trust a browser
supplied snapshot, and pin the relay signing key out of band.
"""
import base64
import hashlib
import json
import re
import queue
import threading
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit

from coincurve import PublicKeyXOnly
from membership import ALLOW, DENY, UNAVAILABLE

TYPES = ['dm', 'forum', 'stream', 'system', 'workflow']
MAX_BYTES = 1024 * 1024


def query_body(actor):
    return json.dumps([{'kinds': [39008], '#p': [actor], '#t': TYPES,
                        'membership_snapshot': 1}], separators=(',', ':')).encode()


def _valid_event(event, key, kind):
    if not isinstance(event, dict) or event.get('pubkey') != key or event.get('kind') != kind:
        return False
    if type(event.get('created_at')) is not int or abs(time.time() - event['created_at']) > 60:
        return False
    try:
        canonical = json.dumps([0, key, event['created_at'], kind, event['tags'], event['content']],
                               ensure_ascii=False, separators=(',', ':')).encode()
        digest = hashlib.sha256(canonical).digest()
        return event['id'] == digest.hex() and PublicKeyXOnly(bytes.fromhex(key)).verify(bytes.fromhex(event['sig']), digest)
    except (KeyError, TypeError, ValueError):
        return False


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class ViewerMembership:
    """No positive cache: each GUI read checks a fresh signed relay response."""
    def __init__(self, relay_origin, relay_pubkey, timeout=2.0):
        parsed = urlsplit(relay_origin)
        if (not parsed.hostname or parsed.path or parsed.query or parsed.fragment or parsed.username or parsed.password
                or (parsed.scheme != 'https' and not (parsed.scheme == 'http' and parsed.hostname in ('localhost', '127.0.0.1', '::1')))):
            raise ValueError('invalid relay origin')
        if not re.fullmatch(r'[0-9a-f]{64}', relay_pubkey or '') or not 0 < timeout <= 2:
            raise ValueError('relay public key and bounded timeout required')
        self.origin, self.relay_pubkey, self.timeout = relay_origin, relay_pubkey, timeout
        self.metrics = lambda *args: None
        self.slots = threading.BoundedSemaphore(16)

    def any_member(self, actor, channels):
        # Legacy routes do not yet accept a viewer proof and therefore fail closed.
        return UNAVAILABLE

    def member(self, actor, channel):
        return UNAVAILABLE

    def member_with_proof(self, actor, channel, headers):
        if not self.slots.acquire(blocking=False): return UNAVAILABLE
        result = queue.Queue(maxsize=1)
        def check():
            try:
                result.put(self._member_with_proof(actor, channel, headers))
            except Exception:
                result.put(UNAVAILABLE)
            finally:
                self.slots.release()
        threading.Thread(target=check, daemon=True).start()
        try:
            return result.get(timeout=self.timeout)
        except queue.Empty:
            return UNAVAILABLE

    def _member_with_proof(self, actor, channel, headers):
        values = headers.get_all('X-Buzz-Membership-Proof') or []
        if len(values) != 1 or len(values[0]) > 8192 or not values[0].startswith('Nostr '):
            return DENY
        if not re.fullmatch(r'[0-9a-f]{64}', actor or ''):
            return DENY
        body = query_body(actor)
        try:
            event = json.loads(base64.b64decode(values[0][6:], validate=True))
            if not _valid_event(event, actor, 27235): return DENY
            tags = event['tags']
            for name, expected in (('u', self.origin + '/query'), ('method', 'POST'),
                                   ('payload', hashlib.sha256(body).hexdigest())):
                if [tag for tag in tags if isinstance(tag, list) and tag and tag[0] == name] != [[name, expected]]:
                    return DENY
            request = urllib.request.Request(self.origin + '/query', data=body, method='POST',
                headers={'Content-Type': 'application/json', 'Authorization': values[0]})
            opener = urllib.request.build_opener(_NoRedirect())
            with opener.open(request, timeout=self.timeout) as response:
                raw = response.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES: return UNAVAILABLE
            result = json.loads(raw)
            signed = result['event']
            if result.get('membership_snapshot') != 1 or not _valid_event(signed, self.relay_pubkey, 39008):
                return UNAVAILABLE
            content = json.loads(signed['content'])
            if (content.get('request_id') != event['id'] or content.get('viewer') != actor
                    or content.get('complete') is not True or content.get('types') != TYPES
                    or urlsplit('//' + content.get('host', '')).hostname != urlsplit(self.origin).hostname
                    or not isinstance(content.get('channels'), list)):
                return UNAVAILABLE
            return ALLOW if any(isinstance(c, dict) and c.get('id') == channel and c.get('archived') is False
                                for c in content['channels']) else DENY
        except urllib.error.HTTPError as exc:
            return DENY if exc.code in (400, 401, 403) else UNAVAILABLE
        except (OSError, ValueError, KeyError, TypeError, UnicodeError):
            return UNAVAILABLE
