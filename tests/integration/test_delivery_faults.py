from tests.support import free_port
import os, subprocess, sys, tempfile, threading, time, unittest, uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import psycopg
from tests.integration.test_registry import DSN
from tests.support import WINDOW, start_worker, stop_worker

def receiver(test, handler):
    server=ThreadingHTTPServer(('127.0.0.1',free_port()),handler); threading.Thread(target=server.serve_forever,daemon=True).start()
    test.addCleanup(server.server_close); test.addCleanup(server.shutdown)
    return 'http://127.0.0.1:%d/' % server.server_port

def enqueue(url):
    tenant=uuid.uuid4().hex
    with psycopg.connect(DSN) as db: db.execute("INSERT INTO outbox (tenant_id,project_id,delivery_key,url,payload) VALUES (%s,'p',%s,%s,'{}')",(tenant,tenant,url))
    return tenant

def wait_for(query, args, done):
    deadline=time.monotonic()+WINDOW; row=None
    while time.monotonic()<deadline:
        with psycopg.connect(DSN) as db: row=db.execute(query,args).fetchone()
        if done(row): break
        time.sleep(.1)
    return row

class DeliveryFaultTests(unittest.TestCase):
    def test_real_failed_sends_retry_and_dead_letter(self):
        seen=[]
        class Receiver(BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers['Content-Length'])); seen.append(self.headers['Idempotency-Key']); self.send_response(500); self.end_headers()
            def log_message(self,*args): pass
        tenant=enqueue(receiver(self,Receiver))
        env=dict(os.environ,REGISTRY_DATABASE_URL=DSN,REGISTRY_TENANT_ID=tenant,REGISTRY_PROJECT_ID='p',REGISTRY_MAX_ATTEMPTS='3')
        worker,_=start_worker(env)
        try:
            # Backoff is 0.5-1 s, then 1-2 s, before the third attempt; the window covers both.
            row=wait_for('SELECT attempts FROM dead_letters WHERE tenant_id=%s AND project_id=%s',(tenant,'p'),bool)
            self.assertIsNotNone(row); self.assertEqual(row[0],3); self.assertEqual(seen,[tenant]*3)
        finally:
            stop_worker(worker)

    def test_two_worker_processes_race_after_lease_expiry(self):
        received=threading.Event(); release=threading.Event(); effects=set(); calls=[]
        class Receiver(BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers['Content-Length'])); key=self.headers['Idempotency-Key']; effects.add(key); calls.append(key)
                if len(calls)==1: received.set(); release.wait(8)
                self.send_response(204); self.end_headers()
            def log_message(self,*args): pass
        tenant=enqueue(receiver(self,Receiver))
        env=dict(os.environ,REGISTRY_DATABASE_URL=DSN,REGISTRY_TENANT_ID=tenant,REGISTRY_PROJECT_ID='p')
        first,_=start_worker(env); second=None
        try:
            self.assertTrue(received.wait(WINDOW))
            with psycopg.connect(DSN) as db: db.execute("UPDATE outbox SET lease_until=now()-interval '1 second' WHERE tenant_id=%s AND project_id='p'",(tenant,))
            second,_=start_worker(env)
            row=wait_for("SELECT generation,delivered_at FROM outbox WHERE tenant_id=%s AND project_id='p'",(tenant,),lambda r: r and r[1])
            self.assertTrue(row and row[1]); self.assertEqual(row[0],2); self.assertEqual(effects,{tenant}); self.assertEqual(len(calls),2)
            release.set(); time.sleep(.5)
            with psycopg.connect(DSN) as db: self.assertEqual(db.execute("SELECT generation FROM outbox WHERE tenant_id=%s AND project_id='p'",(tenant,)).fetchone()[0],2)
        finally:
            release.set()
            for worker in (first,second): stop_worker(worker)

    def test_graceful_shutdown_waits_for_inflight_delivery(self):
        received=threading.Event(); release=threading.Event()
        class Receiver(BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers['Content-Length'])); received.set(); release.wait(WINDOW); self.send_response(204); self.end_headers()
            def log_message(self,*args): pass
        tenant=enqueue(receiver(self,Receiver))
        flag=os.path.join(tempfile.mkdtemp(),'stop')
        env=dict(os.environ,REGISTRY_DATABASE_URL=DSN,REGISTRY_TENANT_ID=tenant,REGISTRY_PROJECT_ID='p',REGISTRY_TEST_STOP_FLAG=flag)
        # The worker interrupts itself once the test creates the flag file, while a send is in flight.
        code=("import os,signal,threading,time,outbox\n"
              "def watch():\n"
              "    while not os.path.exists(os.environ['REGISTRY_TEST_STOP_FLAG']): time.sleep(.05)\n"
              "    signal.raise_signal(signal.SIGINT)\n"
              "threading.Thread(target=watch,daemon=True).start()\n"
              "outbox.run()\n")
        worker,_=start_worker(env,code)
        try:
            self.assertTrue(received.wait(WINDOW))
            open(flag,'w').close(); time.sleep(1); self.assertIsNone(worker.poll()); release.set()
            self.assertEqual(worker.wait(timeout=WINDOW),0)
            with psycopg.connect(DSN) as db: self.assertIsNotNone(db.execute("SELECT delivered_at FROM outbox WHERE tenant_id=%s AND project_id='p'",(tenant,)).fetchone()[0])
        finally:
            release.set()
            if worker.poll() is None: worker.kill(); worker.wait(timeout=5)

    def test_permanent_client_error_dead_letters_immediately(self):
        seen=[]
        class Receiver(BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers['Content-Length'])); seen.append(1); self.send_response(400); self.end_headers()
            def log_message(self,*args): pass
        tenant=enqueue(receiver(self,Receiver))
        env=dict(os.environ,REGISTRY_DATABASE_URL=DSN,REGISTRY_TENANT_ID=tenant,REGISTRY_PROJECT_ID='p')
        worker,_=start_worker(env)
        try:
            row=wait_for('SELECT attempts FROM dead_letters WHERE tenant_id=%s AND project_id=%s',(tenant,'p'),bool)
            self.assertEqual(row,(1,)); self.assertEqual(seen,[1])
        finally:
            stop_worker(worker)

    def test_orphaned_sender_exits_at_own_deadline(self):
        connected=threading.Event(); disconnected=threading.Event()
        class Receiver(BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers['Content-Length'])); connected.set(); self.connection.settimeout(6)
                try:
                    if self.connection.recv(1) == b'': disconnected.set()
                except ConnectionResetError: disconnected.set()
            def log_message(self,*args): pass
        url=receiver(self,Receiver)
        code="import outbox; outbox.send_with_deadline(%r,'key',{},2)" % url
        parent=subprocess.Popen([sys.executable,'-c',code],cwd=os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
        try:
            self.assertTrue(connected.wait(WINDOW)); parent.kill(); parent.wait(timeout=5)
            self.assertTrue(disconnected.wait(10))
        finally:
            if parent.poll() is None: parent.kill(); parent.wait(timeout=5)
