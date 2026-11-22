"""Exercise a fresh relay started by this directory's Compose project."""
import base64
import hashlib
import json
import subprocess
import time
import urllib.request
import urllib.error
import uuid
from pathlib import Path

from coincurve import PrivateKey, PublicKeyXOnly
from membership_http import MembershipClient

ORIGIN = 'http://127.0.0.1:56100'
COMPOSE = Path(__file__).with_name('compose.yaml')
SERVICE = (3).to_bytes(32, 'big')
OWNER = (4).to_bytes(32, 'big')
MEMBER = (5).to_bytes(32, 'big')
STRANGER = (6).to_bytes(32, 'big')


def pubkey(key):
    return PublicKeyXOnly.from_secret(key).format().hex()


def publish(key, kind, tags):
    public = pubkey(key)
    now = int(time.time())
    raw = json.dumps([0, public, now, kind, tags, ''], separators=(',', ':')).encode()
    digest = hashlib.sha256(raw).digest()
    event = dict(pubkey=public, created_at=now, kind=kind, tags=tags, content='',
                 id=digest.hex(), sig=PrivateKey(key).sign_schnorr(digest).hex())
    body = json.dumps(event, separators=(',', ':')).encode()
    request = urllib.request.Request(ORIGIN + '/events', body, headers={
        'Content-Type': 'application/json', 'X-Pubkey': public})
    with urllib.request.urlopen(request, timeout=5) as response:
        result = json.load(response)
    assert result.get('accepted') is True, result


def proof_request(channel, member):
    body = json.dumps({'channel': channel, 'pubkey': member}, separators=(',', ':')).encode()
    target = ORIGIN + '/channel-membership/check'
    tags = [['u', target], ['method', 'POST'], ['payload', hashlib.sha256(body).hexdigest()]]
    public = pubkey(SERVICE)
    now = int(time.time())
    digest = hashlib.sha256(json.dumps([0, public, now, 27235, tags, ''], separators=(',', ':')).encode()).digest()
    event = dict(pubkey=public, created_at=now, kind=27235, tags=tags, content='', id=digest.hex(),
                 sig=PrivateKey(SERVICE).sign_schnorr(digest).hex())
    auth = 'Nostr ' + base64.b64encode(json.dumps(event, separators=(',', ':')).encode()).decode()
    return body, {'Authorization': auth, 'Content-Type': 'application/json'}


def status(url, body, headers):
    try:
        with urllib.request.urlopen(urllib.request.Request(url, body, headers), timeout=3) as response:
            return response.status
    except urllib.error.HTTPError as exc:
        return exc.code


def compose(*args):
    subprocess.run(['docker', 'compose', '-p', 'brc-identity', '-f', str(COMPOSE), *args], check=True)


def main():
    channel = str(uuid.uuid4())
    publish(OWNER, 9007, [['h', channel], ['name', 'fixture'],
                          ['channel_type', 'stream'], ['visibility', 'open']])
    publish(OWNER, 9000, [['h', channel], ['p', pubkey(MEMBER)]])
    client = MembershipClient(ORIGIN, '127.0.0.1', .5, SERVICE)
    other = MembershipClient(ORIGIN, '127.0.0.1', .5, OWNER)
    assert client(ORIGIN, channel, pubkey(MEMBER)) is True
    assert client(ORIGIN, channel, pubkey(STRANGER)) is False
    assert other(ORIGIN, channel, pubkey(MEMBER)) is None
    body, headers = proof_request(channel, pubkey(MEMBER))
    target = ORIGIN + '/channel-membership/check'
    assert status(target + '?extra=1', body, headers) == 400
    assert status(target, body, headers) == 200
    assert status(target, body, headers) == 401
    start = time.monotonic()
    publish(OWNER, 9001, [['h', channel], ['p', pubkey(MEMBER)]])
    assert client(ORIGIN, channel, pubkey(MEMBER)) is False
    print(f'revocation visible in {time.monotonic() - start:.3f}s')
    compose('pause', 'relay')
    try:
        start = time.monotonic()
        assert client(ORIGIN, channel, pubkey(MEMBER)) is None
        assert time.monotonic() - start < 1.5
        print(f'hung relay denied in {time.monotonic() - start:.3f}s')
    finally:
        compose('unpause', 'relay')
    compose('stop', 'relay')
    start = time.monotonic()
    assert client(ORIGIN, channel, pubkey(MEMBER)) is None
    assert time.monotonic() - start < 1.5
    print(f'stopped relay denied in {time.monotonic() - start:.3f}s')


if __name__ == '__main__':
    main()
