"""Helpers for tests that run the real outbox worker as a child process."""
import os
import queue
import subprocess
import sys
import threading
import socket

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# Wall-clock budget for one worker step (start, claim, send, ack). A loaded machine can take several
# seconds per child process, so tests wait on events up to this bound instead of fixed sleeps.
WINDOW = float(os.environ.get('REGISTRY_TEST_WINDOW', '30'))


def free_port():
    """Find a free loopback port within this lane's test range."""
    for port in range(56201, 56300):
        if port in (56220, 56287, 56288):
            continue
        with socket.socket() as probe:
            try:
                probe.bind(('127.0.0.1', port))
            except OSError:
                continue
            return port
    raise RuntimeError('no free L2 test port')


def hmac_headers(secret, body, stamp=None, **extra):
    """X-Timestamp and X-Signature for a body signed with a fake test secret."""
    import hashlib, hmac, time
    stamp = str(int(time.time())) if stamp is None else str(stamp)
    signature = hmac.new(secret.encode(), stamp.encode() + b'.' + body, hashlib.sha256).hexdigest()
    return dict({'X-Timestamp': stamp, 'X-Signature': signature, 'Content-Type': 'application/json'}, **extra)


class TestKey:
    """A throwaway secp256k1 key that signs NIP-98 kind 27235 events for tests."""

    def __init__(self, secret=None):
        import secrets
        from coincurve import PrivateKey, PublicKeyXOnly
        self.secret = secret or secrets.token_bytes(32)
        self.private = PrivateKey(self.secret)
        self.pubkey = PublicKeyXOnly.from_secret(self.secret).format().hex()

    def authorization(self, method, url, body=b'', created_at=None):
        import base64, hashlib, json, secrets, time
        tags = [['u', url], ['method', method], ['payload', hashlib.sha256(body).hexdigest()], ['nonce', secrets.token_hex(8)]]
        created_at = int(time.time()) if created_at is None else created_at
        serialized = json.dumps([0, self.pubkey, created_at, 27235, tags, ''], ensure_ascii=False, separators=(',', ':')).encode()
        digest = hashlib.sha256(serialized).digest()
        event = {'pubkey': self.pubkey, 'created_at': created_at, 'kind': 27235, 'tags': tags, 'content': '',
                 'id': digest.hex(), 'sig': self.private.sign_schnorr(digest).hex()}
        return 'Nostr ' + base64.b64encode(json.dumps(event, separators=(',', ':')).encode()).decode()


def http(url, data=None, headers=None, method=None):
    """(status, decoded JSON body) of one loopback request."""
    import json
    from urllib.request import Request, urlopen
    from urllib.error import HTTPError
    req = Request(url, data=data, headers=headers or {}, method=method)
    try:
        with urlopen(req, timeout=10) as r: return r.status, json.loads(r.read() or b'{}')
    except HTTPError as e:
        return e.code, json.loads(e.read() or b'{}')


def serve(server):
    """Start a make_server() instance on a thread; returns its base URL and a stop function."""
    threading.Thread(target=server.serve_forever, daemon=True).start()
    def stop():
        server.shutdown(); server.server_close()
    return 'http://127.0.0.1:%d' % server.server_port, stop


def start_worker(env, code=None):
    """Start outbox.py (or `python -c code` that calls outbox.run) and wait for its ready line.

    The metrics port defaults to a probed free port in the lane range. Another process can
    bind it between the probe and the worker bind. Returns (process, metrics_port).
    """
    env = dict(env, PYTHONUNBUFFERED='1')
    env.setdefault('REGISTRY_METRICS_PORT', str(free_port()))
    args = [sys.executable, '-c', code] if code else [sys.executable, os.path.join(HERE, 'outbox.py')]
    proc = subprocess.Popen(args, env=env, cwd=HERE, stdout=subprocess.PIPE, text=True)
    lines = queue.Queue()

    def pump():
        # Keep draining stdout so the worker never blocks on a full pipe.
        with proc.stdout:
            for line in proc.stdout:
                lines.put(line)
        lines.put(None)
    threading.Thread(target=pump, daemon=True).start()
    try:
        line = lines.get(timeout=WINDOW)
    except queue.Empty:
        line = None
    if not line or not line.startswith('ready metrics_port='):
        if proc.poll() is None:
            proc.kill()
        proc.wait(timeout=5)
        raise AssertionError('worker did not report ready')
    return proc, int(line.strip().split('=', 1)[1])


def stop_worker(proc):
    if proc is not None and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
