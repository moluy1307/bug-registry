"""Leased outbox. The destination must enforce the stable idempotency key."""
import json
import os
import random
import signal
import subprocess
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.request import Request, urlopen
from urllib.error import HTTPError
import psycopg
from psycopg.rows import dict_row

class PermanentDeliveryError(Exception):
    pass

class Outbox:
    def __init__(self, dsn, tenant_id, project_id):
        # Every query below filters on this scope; an empty one must never reach them.
        if not all(isinstance(x, str) and x.strip() for x in (tenant_id, project_id)): raise ValueError('scope required')
        self.dsn, self.tenant_id, self.project_id = dsn, tenant_id, project_id
        self.claim_dead_lettered = 0
    def connect(self):
        return psycopg.connect(self.dsn, row_factory=dict_row, connect_timeout=5)
    def gauges(self):
        """Point-in-time values over rows that still exist; they can fall when rows are removed."""
        with self.connect() as db:
            out=db.execute("SELECT count(*) AS pending, coalesce(extract(epoch from (now()-min(available_at))),0) AS age FROM outbox WHERE tenant_id=%s AND project_id=%s AND delivered_at IS NULL",(self.tenant_id,self.project_id)).fetchone()
            dead=db.execute("SELECT count(*) AS n FROM dead_letters WHERE tenant_id=%s AND project_id=%s",(self.tenant_id,self.project_id)).fetchone()['n']
            inbox=db.execute("SELECT coalesce(sum(attempts) FILTER (WHERE processed_at IS NULL),0) AS attempts, count(*) FILTER (WHERE parked_at IS NOT NULL) AS parked FROM inbox WHERE tenant_id=%s AND project_id=%s",(self.tenant_id,self.project_id)).fetchone()
            # Bug deploy rows a later job can still settle: unknown for a missing ancestry fact (compare
            # outage or no compare client) or a dead-lettered job, or pending while a containment job
            # or fan-out has not re-evaluated them (a pending row keeps its last derived state).
            # Unsuccessful deployment statuses never make a row, so a failed deploy does not hold
            # these gauges up. The age runs from unchecked_since, which a failed job keeps, so it
            # grows for as long as the rows stay unsettled.
            deploys=db.execute("""SELECT count(*) FILTER (WHERE reason IN ('current_undetermined','window_undetermined','containment_dead_letter')) AS unchecked,
                count(*) FILTER (WHERE recheck_pending) AS deferred, coalesce(%s-min(unchecked_since),0) AS age
                FROM bug_deployments WHERE tenant_id=%s AND project_id=%s AND unchecked_since IS NOT NULL""",(time.time(),self.tenant_id,self.project_id)).fetchone()
            jobs=db.execute("""SELECT count(*) FILTER (WHERE state IN ('pending','running')) AS backlog, count(*) FILTER (WHERE state='dead_letter' AND resolved_at IS NULL) AS dead,
                coalesce(sum(parked_triggers) FILTER (WHERE state='dead_letter' AND resolved_at IS NULL),0) AS parked FROM containment_jobs WHERE tenant_id=%s AND project_id=%s""",(self.tenant_id,self.project_id)).fetchone()
            fanouts=db.execute("SELECT count(*) FILTER (WHERE state='dead_letter' AND resolved_at IS NULL) AS dead FROM containment_fanouts WHERE tenant_id=%s AND project_id=%s",(self.tenant_id,self.project_id)).fetchone()
            return {
                'registry_outbox_pending': out['pending'],
                'registry_outbox_oldest_pending_age_seconds': max(0,float(out['age'])),
                'registry_outbox_dead_letter_backlog': dead,
                'registry_inbox_unprocessed_attempts': inbox['attempts'],
                'registry_inbox_parked': inbox['parked'],
                'registry_deployment_containment_unchecked': deploys['unchecked'],
                'registry_deployment_recheck_deferred': deploys['deferred'],
                'registry_deployment_oldest_unchecked_age_seconds': max(0,float(deploys['age'])),
                'containment_backlog': jobs['backlog'],
                'containment_dead_letter_backlog': jobs['dead'],
                'containment_parked_triggers': int(jobs['parked']),
                'containment_fanout_dead_letter_backlog': fanouts['dead'],
            }
    def claim(self, owner, seconds, max_attempts=5):
        with self.connect() as db:
            moved=db.execute('''WITH exhausted AS (SELECT id FROM outbox WHERE tenant_id=%s AND project_id=%s AND delivered_at IS NULL AND attempts >= %s AND (lease_until IS NULL OR lease_until < now()) FOR UPDATE SKIP LOCKED), moved AS (DELETE FROM outbox WHERE id IN (SELECT id FROM exhausted) RETURNING *) INSERT INTO dead_letters (id,tenant_id,project_id,delivery_key,url,payload,attempts) SELECT id,tenant_id,project_id,delivery_key,url,payload,attempts FROM moved''',(self.tenant_id,self.project_id,max_attempts))
            self.claim_dead_lettered += moved.rowcount
            return db.execute('''WITH candidate AS (SELECT id FROM outbox
                WHERE tenant_id=%s AND project_id=%s AND delivered_at IS NULL AND available_at<=now()
                AND (lease_until IS NULL OR lease_until<now()) ORDER BY id FOR UPDATE SKIP LOCKED LIMIT 1)
                UPDATE outbox o SET lease_owner=%s,lease_until=now()+(%s * interval '1 second'),
                generation=o.generation+1, attempts=o.attempts+1 FROM candidate c WHERE o.id=c.id
                RETURNING o.*''',(self.tenant_id,self.project_id,owner,seconds)).fetchone()
    def ack(self, item, owner):
        with self.connect() as db:
            return db.execute('''UPDATE outbox SET delivered_at=now(),lease_owner=NULL,lease_until=NULL
                WHERE tenant_id=%s AND project_id=%s AND id=%s AND lease_owner=%s AND generation=%s
                AND lease_until>now() AND delivered_at IS NULL RETURNING id''',
                (self.tenant_id,self.project_id,item['id'],owner,item['generation'])).fetchone() is not None
    def fail(self, item, owner, max_attempts, permanent=False):
        with self.connect() as db:
            row = db.execute('''SELECT * FROM outbox WHERE tenant_id=%s AND project_id=%s AND id=%s
                AND lease_owner=%s AND generation=%s AND lease_until>now() AND delivered_at IS NULL FOR UPDATE''',
                (self.tenant_id,self.project_id,item['id'],owner,item['generation'])).fetchone()
            if not row: return 'lease_lost'
            if permanent or row['attempts'] >= max_attempts:
                db.execute('''INSERT INTO dead_letters (id,tenant_id,project_id,delivery_key,url,payload,attempts)
                    SELECT id,tenant_id,project_id,delivery_key,url,payload,attempts FROM outbox
                    WHERE tenant_id=%s AND project_id=%s AND id=%s''',(self.tenant_id,self.project_id,item['id']))
                db.execute('DELETE FROM outbox WHERE tenant_id=%s AND project_id=%s AND id=%s', (self.tenant_id,self.project_id,item['id']))
                return 'dead_lettered'
            db.execute('''UPDATE outbox SET lease_owner=NULL,lease_until=NULL,available_at=now()+(%s * interval '1 second')
                WHERE tenant_id=%s AND project_id=%s AND id=%s''',
                (random.uniform(0.5,1.0)*min(300,2**min(row['attempts'],8)),self.tenant_id,self.project_id,item['id']))
            return 'retried'

def send_with_deadline(url, key, payload, timeout):
    # A separate process gives the entire HTTP exchange a hard wall-clock limit.
    child=subprocess.Popen([sys.executable,os.path.abspath(__file__),'--send'],stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        child.communicate(json.dumps({'url':url,'key':key,'payload':payload,'timeout':timeout}).encode(),timeout=timeout+1)
    except subprocess.TimeoutExpired:
        child.kill(); child.communicate()
        raise TimeoutError('delivery deadline exceeded')
    if child.returncode == 124: raise TimeoutError('delivery deadline exceeded')
    if child.returncode == 42: raise PermanentDeliveryError('permanent client error')
    if child.returncode: raise OSError('delivery failed')

def send_child():
    item=json.load(sys.stdin)
    timer=threading.Timer(float(item['timeout']),lambda: os._exit(124)); timer.daemon=True; timer.start()
    request=Request(item['url'],data=json.dumps(item['payload']).encode(),headers={'Content-Type':'application/json','Idempotency-Key':item['key']})
    try:
        with urlopen(request,timeout=10): pass
    except HTTPError as exc:
        if 400 <= exc.code < 500 and exc.code not in (408,429): sys.exit(42)
        raise
    finally:
        timer.cancel()

SCOPE_VARIABLES = ('REGISTRY_DATABASE_URL', 'REGISTRY_TENANT_ID', 'REGISTRY_PROJECT_ID')

def run():
    # One worker serves exactly one tenant/project and claims only that scope's rows. Without a
    # scope it does not start at all.
    missing=[name for name in SCOPE_VARIABLES if not os.environ.get(name,'').strip()]
    if missing:
        sys.exit('outbox worker not started: %s missing or empty; run one worker per tenant/project' % ', '.join(missing))
    store = Outbox(os.environ['REGISTRY_DATABASE_URL'],os.environ['REGISTRY_TENANT_ID'],os.environ['REGISTRY_PROJECT_ID'])
    owner = uuid.uuid4().hex
    max_attempts=int(os.environ.get('REGISTRY_MAX_ATTEMPTS','5'))
    lease_seconds=float(os.environ.get('REGISTRY_LEASE_SECONDS','30'))
    send_timeout=10.0
    if lease_seconds <= send_timeout + 1: raise ValueError('lease must exceed send timeout by more than one second')
    counters = {k:0 for k in ('delivered','retried','dead_lettered','lease_lost','db_error')}
    stop = threading.Event()
    class Metrics(BaseHTTPRequestHandler):
        def do_GET(self):
            data = ''.join('# TYPE registry_outbox_%s_total counter\nregistry_outbox_%s_total %d\n' % (k,k,v) for k,v in counters.items()).encode()
            try:
                data += ''.join('# TYPE %s gauge\n%s %s\n' % (k,k,v) for k,v in store.gauges().items()).encode()
            except psycopg.Error:
                counters['db_error'] += 1
                self.send_response(503); self.end_headers(); return
            self.send_response(200); self.send_header('Content-Type','text/plain; version=0.0.4'); self.end_headers(); self.wfile.write(data)
        def log_message(self,*args): pass
    server = ThreadingHTTPServer(('127.0.0.1',int(os.environ.get('REGISTRY_METRICS_PORT','56202'))),Metrics)
    threading.Thread(target=server.serve_forever,daemon=True).start()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    # One line on stdout once metrics are served; port 0 in REGISTRY_METRICS_PORT picks a free port.
    print('ready metrics_port=%d' % server.server_port, flush=True)
    try:
        while not stop.is_set():
            try:
                before=store.claim_dead_lettered
                item = store.claim(owner, lease_seconds, max_attempts)
                counters['dead_lettered'] += store.claim_dead_lettered-before
            except psycopg.Error:
                counters['db_error'] += 1
                stop.wait(random.uniform(1, 3)); continue
            if not item:
                stop.wait(1); continue
            try:
                send_with_deadline(item['url'],item['delivery_key'],item['payload'],send_timeout)
            except Exception as exc:
                try: outcome = store.fail(item,owner,max_attempts,isinstance(exc,PermanentDeliveryError))
                except psycopg.Error:
                    counters['db_error'] += 1; stop.wait(random.uniform(1,3)); continue
            else:
                try: outcome = 'delivered' if store.ack(item,owner) else 'lease_lost'
                except psycopg.Error:
                    counters['db_error'] += 1; stop.wait(random.uniform(1,3)); continue
            counters[outcome] += 1
    finally:
        server.shutdown(); server.server_close()

if __name__ == '__main__':
    if sys.argv[1:] == ['--send']: send_child()
    else: run()
