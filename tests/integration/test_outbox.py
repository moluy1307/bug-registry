from tests.support import free_port
import os
import unittest
import uuid
import psycopg
from psycopg.rows import dict_row
from outbox import Outbox

DSN = os.environ.get('REGISTRY_DATABASE_URL', 'postgresql://registry:local-fixture-only@127.0.0.1:56200/registry')

class OutboxTests(unittest.TestCase):
    def setUp(self):
        self.project = uuid.uuid4().hex
        self.outbox = Outbox(DSN, 't', self.project)
        self.key = uuid.uuid4().hex
        with psycopg.connect(DSN) as db:
            db.execute('INSERT INTO outbox (tenant_id,project_id,delivery_key,url,payload) VALUES (%s,%s,%s,%s,%s)', ('t',self.project,self.key,'http://127.0.0.1:9/', '{}'))
    def test_expired_lease_fences_old_worker(self):
        a = self.outbox.claim('a', 10)
        with psycopg.connect(DSN) as db:
            db.execute("UPDATE outbox SET lease_until=now()-interval '1 second' WHERE id=%s", (a['id'],))
        b = self.outbox.claim('b', 10)
        self.assertEqual(a['delivery_key'],b['delivery_key'])
        self.assertFalse(self.outbox.ack(a, 'a'))
        self.assertTrue(self.outbox.ack(b, 'b'))

    def test_failed_delivery_dead_letters(self):
        item = self.outbox.claim('a', 10)
        self.assertEqual(self.outbox.fail(item,'a', 1), 'dead_lettered')
        with psycopg.connect(DSN, row_factory=dict_row) as db:
            self.assertIsNotNone(db.execute('SELECT id FROM dead_letters WHERE delivery_key=%s',(self.key,)).fetchone())

    def test_worker_restart_after_kill_uses_same_idempotency_key(self):
        import threading
        import time
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        from tests.support import WINDOW, start_worker, stop_worker
        tenant=uuid.uuid4().hex
        seen={}
        keys=[]
        received=threading.Event()
        release=threading.Event()
        class Receiver(BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers['Content-Length']))
                key=self.headers['Idempotency-Key']
                keys.append(key)
                seen.setdefault(key,1)
                received.set()
                release.wait(WINDOW)
                try: self.send_response(204); self.end_headers()
                except OSError: pass
            def log_message(self,*args): pass
        server=ThreadingHTTPServer(('127.0.0.1',free_port()),Receiver)
        threading.Thread(target=server.serve_forever,daemon=True).start()
        self.addCleanup(server.server_close); self.addCleanup(server.shutdown)
        with psycopg.connect(DSN) as db:
            db.execute('INSERT INTO outbox (tenant_id,project_id,delivery_key,url,payload) VALUES (%s,%s,%s,%s,%s)',(tenant,'p',tenant,'http://127.0.0.1:%s/'%server.server_port,'{}'))
        env=dict(os.environ,REGISTRY_DATABASE_URL=DSN,REGISTRY_TENANT_ID=tenant,REGISTRY_PROJECT_ID='p')
        first,_=start_worker(env); second=None
        try:
            self.assertTrue(received.wait(WINDOW))
            first.kill(); first.wait(timeout=5)
            with psycopg.connect(DSN) as db:
                db.execute("UPDATE outbox SET lease_until=now()-interval '1 second' WHERE tenant_id=%s AND project_id='p'",(tenant,))
            release.set()
            second,_=start_worker(env)
            deadline=time.monotonic()+WINDOW
            while time.monotonic()<deadline:
                with psycopg.connect(DSN) as db:
                    if db.execute('SELECT delivered_at IS NOT NULL FROM outbox WHERE tenant_id=%s AND project_id=%s',(tenant,'p')).fetchone()[0]: break
                time.sleep(.1)
            else: self.fail('restart did not deliver')
            self.assertEqual(seen,{tenant:1})
            self.assertTrue(keys and set(keys)=={tenant})
        finally:
            release.set()
            stop_worker(second)
            if first.poll() is None: first.kill(); first.wait(timeout=5)

    def test_worker_without_a_scope_exits_with_a_clear_message(self):
        import subprocess, sys
        from tests.support import HERE, WINDOW
        base={k:v for k,v in os.environ.items() if k not in ('REGISTRY_TENANT_ID','REGISTRY_PROJECT_ID')}
        cases={
            'tenant missing': dict(REGISTRY_PROJECT_ID='p'),
            'tenant empty': dict(REGISTRY_TENANT_ID='',REGISTRY_PROJECT_ID='p'),
            'project missing': dict(REGISTRY_TENANT_ID='t'),
            'project blank': dict(REGISTRY_TENANT_ID='t',REGISTRY_PROJECT_ID='  '),
        }
        for name,scope in cases.items():
            with self.subTest(name):
                env=dict(base,REGISTRY_DATABASE_URL=DSN,REGISTRY_METRICS_PORT=str(free_port()),**scope)
                done=subprocess.run([sys.executable,os.path.join(HERE,'outbox.py')],env=env,cwd=HERE,capture_output=True,text=True,timeout=WINDOW)
                self.assertNotEqual(done.returncode,0)
                self.assertNotIn('ready',done.stdout)
                self.assertIn('outbox worker not started',done.stderr)
                self.assertIn('REGISTRY_TENANT_ID' if name.startswith('tenant') else 'REGISTRY_PROJECT_ID',done.stderr)
        for tenant,project in (('','p'),('t',''),(None,'p')):
            with self.assertRaises(ValueError): Outbox(DSN,tenant,project)

    def test_worker_claims_only_rows_of_its_own_scope(self):
        import threading
        import time
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        from tests.support import WINDOW, start_worker, stop_worker
        tenant=uuid.uuid4().hex; keys=[]
        class Receiver(BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers['Content-Length'])); keys.append(self.headers['Idempotency-Key'])
                self.send_response(204); self.end_headers()
            def log_message(self,*args): pass
        server=ThreadingHTTPServer(('127.0.0.1',free_port()),Receiver)
        threading.Thread(target=server.serve_forever,daemon=True).start()
        self.addCleanup(server.server_close); self.addCleanup(server.shutdown)
        url='http://127.0.0.1:%s/'%server.server_port
        # Rows of the same tenant in another project and of another tenant in the same project go in
        # first, so they have lower ids and a claim without the scope filter would take them first.
        foreign=[(tenant,uuid.uuid4().hex),(uuid.uuid4().hex,'p')]
        with psycopg.connect(DSN) as db:
            for scope in foreign:
                db.execute('INSERT INTO outbox (tenant_id,project_id,delivery_key,url,payload) VALUES (%s,%s,%s,%s,%s)',(*scope,'foreign-'+scope[0]+scope[1],url,'{}'))
            db.execute('INSERT INTO outbox (tenant_id,project_id,delivery_key,url,payload) VALUES (%s,%s,%s,%s,%s)',(tenant,'p','own-'+tenant,url,'{}'))
        worker,_=start_worker(dict(os.environ,REGISTRY_DATABASE_URL=DSN,REGISTRY_TENANT_ID=tenant,REGISTRY_PROJECT_ID='p'))
        try:
            deadline=time.monotonic()+WINDOW
            while time.monotonic()<deadline:
                with psycopg.connect(DSN) as db:
                    if db.execute("SELECT delivered_at IS NOT NULL FROM outbox WHERE tenant_id=%s AND project_id='p'",(tenant,)).fetchone()[0]: break
                time.sleep(.1)
            else: self.fail('own row was not delivered')
            # The worker polls again within a second; give it two more cycles to touch a foreign row.
            time.sleep(2.5)
        finally:
            stop_worker(worker)
        self.assertEqual(keys,['own-'+tenant])
        with psycopg.connect(DSN, row_factory=dict_row) as db:
            for scope in foreign:
                row=db.execute('SELECT attempts,generation,lease_owner,delivered_at FROM outbox WHERE tenant_id=%s AND project_id=%s',scope).fetchone()
                self.assertEqual((row['attempts'],row['generation'],row['lease_owner'],row['delivered_at']),(0,0,None,None))
                db.execute('DELETE FROM outbox WHERE tenant_id=%s AND project_id=%s',scope)

    def test_concurrent_claims_have_one_valid_fence(self):
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=2) as pool:
            claimed=list(pool.map(lambda owner: self.outbox.claim(owner,30), ['a','b']))
        self.assertEqual(sum(item is not None for item in claimed),1)
        winner = next(i for i,item in enumerate(claimed) if item is not None)
        self.assertTrue(self.outbox.ack(claimed[winner],['a','b'][winner]))
