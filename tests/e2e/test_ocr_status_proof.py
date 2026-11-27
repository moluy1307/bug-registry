"""OCR status evidence proof, using GitLab API-shaped fixtures only."""
import unittest
import json
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from api.ocr_status_proof import select_review_status

HEAD = 'a' * 40

def status(**extra):
    return {'id': 51, 'name':'ocr-review','sha':HEAD,'author':{'id':42},'status':'success', **extra}

class OCRStatusProofTest(unittest.TestCase):
    def test_requires_exact_sha_and_author(self):
        self.assertEqual(select_review_status([status()], HEAD, 42)['state'], 'completed')
        self.assertEqual(select_review_status([status(sha='b'*40)], HEAD, 42)['state'], 'unknown')
        self.assertEqual(select_review_status([status(author={'id':7})], HEAD, 42)['state'], 'unknown')
        self.assertEqual(select_review_status([status(name='ci')], HEAD, 42)['state'], 'unknown')

    def test_chooses_latest_status_and_does_not_infer_fix(self):
        result = select_review_status([status(id=51),status(id=52,status='failed')], HEAD, 42)
        self.assertEqual(result['state'], 'failed')
        self.assertEqual(result['status_id'], 52)
        self.assertNotIn('fixed', result)
        self.assertEqual(select_review_status([status(status='pending')], HEAD, 42)['state'], 'running')

    def test_conflicts_and_invalid_are_unknown(self):
        self.assertEqual(select_review_status([status(),status(status='failed')], HEAD, 42)['state'], 'unknown')
        self.assertEqual(select_review_status([status(status='skipped')], HEAD, 42)['state'], 'unknown')
        self.assertEqual(select_review_status([status(status={})], HEAD, 42)['state'], 'unknown')
        self.assertEqual(select_review_status([status()], 'bad-sha', 42)['state'], 'unknown')
        self.assertEqual(select_review_status([status()], HEAD, None)['state'], 'unknown')

    def test_loopback_gitlab_status_api_shape(self):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path != '/api/v4/projects/17/repository/commits/' + HEAD + '/statuses?name=ocr-review':
                    self.send_error(404); return
                self.send_response(200); self.send_header('Content-Type','application/json'); self.end_headers()
                self.wfile.write(json.dumps([status()]).encode())
            def log_message(self,*args): pass
        server = ThreadingHTTPServer(('127.0.0.1',0),Handler)
        threading.Thread(target=server.serve_forever,daemon=True).start()
        self.addCleanup(server.server_close); self.addCleanup(server.shutdown)
        url = 'http://127.0.0.1:%s/api/v4/projects/17/repository/commits/%s/statuses?name=ocr-review' % (server.server_port, HEAD)
        with urllib.request.urlopen(url,timeout=3) as response:
            self.assertEqual(select_review_status(json.load(response),HEAD,42)['state'],'completed')
