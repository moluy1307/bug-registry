from tests.support import free_port
import time, threading, unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from outbox import send_with_deadline

class DeadlineTests(unittest.TestCase):
    def test_send_deadline_covers_delayed_response(self):
        class Slow(BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers['Content-Length'])); time.sleep(3)
                try: self.send_response(204); self.end_headers()
                except OSError: pass
            def log_message(self,*args): pass
        server=ThreadingHTTPServer(('127.0.0.1',free_port()),Slow)
        threading.Thread(target=server.serve_forever,daemon=True).start()
        self.addCleanup(server.server_close); self.addCleanup(server.shutdown)
        start=time.monotonic()
        with self.assertRaises(TimeoutError): send_with_deadline('http://127.0.0.1:%d/' % server.server_port,'k',{},1)
        self.assertLess(time.monotonic()-start,2.5)
