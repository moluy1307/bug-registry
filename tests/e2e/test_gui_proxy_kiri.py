"""Runtime smoke test for GUI proxy. Explicitly uses Kiri and disposable names."""
import json
import os
import subprocess
import time
import unittest
import urllib.request
import urllib.error
import uuid
from pathlib import Path
from tests.support import free_port

IMAGE = os.environ.get('BRC_GUI_IMAGE')
DOCKER = Path(os.environ.get('LOCALAPPDATA', '')) / 'Kiri' / 'bin' / 'docker.exe'


@unittest.skipUnless(IMAGE and DOCKER.is_file(), 'set BRC_GUI_IMAGE for isolated Kiri proxy test')
class GuiProxyKiriTest(unittest.TestCase):
    def docker(self, *args, check=True):
        return subprocess.run([str(DOCKER), '--context', 'kiri', *args], check=check,
                              capture_output=True, text=True, timeout=90)

    def test_real_proxy_forwards_proofs_and_preserves_security_headers(self):
        suffix = uuid.uuid4().hex[:12]
        network, api, gui = ('brc-gui-test-' + suffix, 'brc-api-' + suffix, 'brc-web-' + suffix)
        self.docker('network', 'create', network)
        self.addCleanup(lambda: self.docker('network', 'rm', network, check=False))
        script = '''from http.server import BaseHTTPRequestHandler,HTTPServer
import json
class H(BaseHTTPRequestHandler):
 def do_GET(self):
  raw=json.dumps({'auth':self.headers.get('Authorization'),'proof':self.headers.get('X-Buzz-Membership-Proof'),'path':self.path}).encode()
  self.send_response(200); self.end_headers(); self.wfile.write(raw)
HTTPServer(('0.0.0.0',56203),H).serve_forever()'''
        self.docker('run', '-d', '--name', api, '--network', network, '--network-alias', 'api',
                    'python:3.12-alpine', 'python', '-c', script)
        self.addCleanup(lambda: self.docker('rm', '-f', api, check=False))
        port = free_port()
        self.docker('run', '-d', '--name', gui, '--network', network, '-p', '127.0.0.1:%d:8080' % port, IMAGE)
        self.addCleanup(lambda: self.docker('rm', '-f', gui, check=False))
        base = 'http://127.0.0.1:%d' % port
        for attempt in range(30):
            try:
                with urllib.request.urlopen(base + '/', timeout=2) as response:
                    self.assertEqual(response.status, 200)
                    self.assertIn('frame-ancestors', response.headers['Content-Security-Policy'])
                break
            except OSError:
                if attempt == 29: raise
                time.sleep(.2)
        req = urllib.request.Request(base + '/bug-registry/v1/test', headers={
            'Authorization': 'Nostr fixture-auth', 'X-Buzz-Membership-Proof': 'Nostr fixture-proof'})
        for attempt in range(30):
            try:
                with urllib.request.urlopen(req, timeout=5) as response:
                    data = json.load(response)
                    self.assertEqual(response.headers['Cache-Control'], 'no-store')
                    self.assertIn('frame-ancestors', response.headers['Content-Security-Policy'])
                break
            except urllib.error.HTTPError as exc:
                if exc.code != 502 or attempt == 29: raise
                time.sleep(.2)
        self.assertEqual(data, {'auth':'Nostr fixture-auth','proof':'Nostr fixture-proof','path':'/v1/test'})
        framed = 'brc-framed-' + suffix
        framed_port = free_port()
        self.docker('run','-d','--name',framed,'--network',network,'-p','127.0.0.1:%d:8080' % framed_port,
                    '-e','REGISTRY_BUZZ_FRAME_ORIGIN=http://tauri.localhost',IMAGE)
        self.addCleanup(lambda: self.docker('rm','-f',framed,check=False))
        for attempt in range(30):
            try:
                with urllib.request.urlopen('http://127.0.0.1:%d/' % framed_port,timeout=2) as response:
                    policy=response.headers['Content-Security-Policy']
                break
            except OSError:
                if attempt == 29: raise
                time.sleep(.2)
        self.assertIn('frame-ancestors http://tauri.localhost',policy)
        self.assertNotIn('frame-ancestors *',policy)
        bad = self.docker('run','--rm','--network',network,
                          '-e','REGISTRY_BUZZ_FRAME_ORIGIN=https://evil.example',IMAGE,check=False)
        self.assertNotEqual(bad.returncode,0)
        self.assertIn('Invalid REGISTRY_BUZZ_FRAME_ORIGIN',bad.stderr)
