import json
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from api.ocr_reconciler import OCRReconciler

HEAD = 'a'*40
class OCRReconcilerTest(unittest.TestCase):
    def setUp(self):
        self.requests = []
        self.mode = 'success'
        outer = self
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                if outer.mode == 'slow': time.sleep(.2)
                outer.requests.append((self.path,self.headers.get('PRIVATE-TOKEN')))
                if '/merge_requests/7' in self.path:
                    count = sum('/merge_requests/7' in path for path,_ in outer.requests)
                    body = {'sha': 'b'*40 if outer.mode == 'race' and count > 1 else HEAD}
                    next_page = ''
                elif '/statuses?' in self.path:
                    if outer.mode == 'error': self.send_error(503); return
                    page = self.path.split('page=')[-1].split('&')[0]
                    body = ([{'id':10,'name':'ocr-review','sha':HEAD,'status':'success','author':{'id':42}}] if page == '2' else [])
                    next_page = '2' if page == '1' else ''
                else:
                    self.send_error(404); return
                raw=json.dumps(body).encode(); self.send_response(200)
                self.send_header('Content-Type','application/json'); self.send_header('X-Next-Page',next_page)
                self.send_header('Content-Length',str(len(raw))); self.end_headers(); self.wfile.write(raw)
            def log_message(self,*args): pass
        self.server = ThreadingHTTPServer(('127.0.0.1',0),Handler)
        threading.Thread(target=self.server.serve_forever,daemon=True).start()
        self.addCleanup(self.server.server_close); self.addCleanup(self.server.shutdown)
        self.now = 1000.0
        self.client = OCRReconciler('http://127.0.0.1:%s' % self.server.server_port,
                                    'fixture-token',17,42, enabled=True, clock=lambda:self.now, fresh_for=30)

    def test_fetch_all_pages_with_head_check_and_expire(self):
        self.assertEqual(self.client.reconcile(7)['state'],'completed')
        self.assertEqual(len(self.requests),4)
        self.assertTrue(all(token == 'fixture-token' for _,token in self.requests))
        self.assertEqual(self.client.current(7)['state'],'completed')
        self.now += 31
        self.assertEqual(self.client.current(7)['state'],'unknown')

    def test_changed_head_and_error_clear_previously_trusted_result(self):
        self.assertEqual(self.client.reconcile(7)['state'],'completed')
        self.mode = 'race'; self.requests.clear()
        self.assertEqual(self.client.reconcile(7)['state'],'unknown')
        self.assertEqual(self.client.current(7)['state'],'unknown')
        self.mode = 'error'; self.requests.clear()
        self.assertEqual(self.client.reconcile(7)['state'],'unknown')

    def test_disabled_refuses_network_and_untrusted_origin(self):
        self.client.enabled = False
        self.assertEqual(self.client.reconcile(7)['state'],'unknown')
        self.assertEqual(self.requests,[])
        with self.assertRaises(ValueError): OCRReconciler('http://example.com','fixture',17,42,enabled=True)

    def test_total_deadline_does_not_allow_late_success(self):
        self.mode = 'slow'
        self.client.overall_timeout = .3
        start=time.monotonic()
        self.assertEqual(self.client.reconcile(7)['state'],'unknown')
        self.assertLess(time.monotonic()-start, .7)
        time.sleep(.9)
        self.assertEqual(self.client.current(7)['state'],'unknown')
