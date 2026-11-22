"""Loopback HTTP boundary of the registry (routes of api/openapi.yaml, served under its prefix).

Who may call what:
- POST /v1/webhooks/{source}: HMAC-signed source deliveries (inbox.accept for the contract sources).
- POST .../occurrences: trusted ingest only, HMAC-signed with a per-ingest-source secret whose
  configured scope must equal the path scope. A client (NIP-98) principal is refused with 403.
- Bug reads, human axis observations, decisions and message lookup: a verified client principal
  (injected verifier) plus current membership from the injected MembershipAuthority. Without
  either, these routes answer 503.
"""
import hashlib
import json
import logging
import os
import re
import uuid
import threading
import copy
import time
import psycopg
from psycopg.types.json import Jsonb
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import inbox
from registry import Registry, OccurrenceRejected, resolve_channel
from security import authorize, authenticate_webhook, Deny, Principal
from inbox import receive, DeliveryConflict
from lifecycle import STATES
from membership import ALLOW, DENY

log = logging.getLogger('registry.server')

HUMAN_AXES = ('investigation', 'reproduction', 'verification')
# Deny reasons that mean an authority did not answer; every other reason is an invalid identity.
UNAVAILABLE = ('verifier_unavailable', 'verifier_invalid', 'replay_unavailable', 'resource_unavailable',
               'membership_unavailable', 'rate_limited')
INBOX_COUNTERS = ('processed', 'duplicate', 'dead_letter', 'quarantined', 'event_time_rejected', 'raw')


class NotFound(Exception):
    pass


class Conflict(Exception):
    def __init__(self, body):
        super().__init__(body.get('code'))
        self.body = body


def _idempotency_key(handler):
    values = handler.headers.get_all('Idempotency-Key') or []
    if len(values) != 1 or not 1 <= len(values[0]) <= 128: raise ValueError('Idempotency-Key required')
    return values[0]


def _uuid(value):
    if not isinstance(value, str): raise ValueError('uuid required')
    return str(uuid.UUID(value))


def ingest_scope(handler, body, now=None):
    """(tenant_id, project_id, ingest source) of an HMAC-signed ingest request, or raise.

    PermissionError('unauthenticated') -> 401, PermissionError('forbidden') -> 403.
    """
    names = handler.headers.get_all('X-Ingest-Source') or []
    if not names:
        # A client principal (NIP-98 or other Authorization) is not an ingest service.
        if handler.headers.get('Authorization'): raise PermissionError('forbidden')
        raise PermissionError('unauthenticated')
    if len(names) != 1 or not re.fullmatch(r'[a-z0-9_]{1,64}', names[0]): raise PermissionError('unauthenticated')
    prefix = 'REGISTRY_INGEST_' + names[0].upper()
    secret, tenant, project = (os.environ.get(prefix + suffix, '') for suffix in ('', '_TENANT', '_PROJECT'))
    if not secret or not tenant or not project: raise PermissionError('unauthenticated')
    if not authenticate_webhook(secret, handler.headers.get('X-Timestamp', ''), body, handler.headers.get('X-Signature', ''), now=now):
        raise PermissionError('unauthenticated')
    return tenant, project, names[0]


def make_server(dsn, verifier=None, port=0, membership=None, ingest_processor=None):
    """membership is a membership.MembershipAuthority. With one, a bug read or a human write needs
    current membership of a channel bound to the bug (404 when none, 503 when the relay does not
    answer), and /v1/messages/{channel}/{event} is served. Without one, those routes answer 503.
    ingest_processor(db, scope, source, body), when given, processes a new contract delivery inside
    its inbox transaction; without it the receipt stays pending for inbox.replay_pending."""
    metric_lock=threading.Lock()
    membership_counts={name: 0 for name in ('allow','deny','unavailable','cap_hit','timeout','cache_hit','cache_miss')}
    inbox_counts={name: 0 for name in INBOX_COUNTERS}
    if membership is not None:
        membership = copy.copy(membership)
        prior_metrics=getattr(membership, 'metrics', lambda *args: None)
        def record_metric(name, value):
            if name in ('membership_cap_hit','membership_timeout','membership_cache_hit','membership_cache_miss'):
                with metric_lock: membership_counts[name.removeprefix('membership_')] += value
            prior_metrics(name, value)
        membership.metrics=record_metric
    def member_check(method, *args):
        verdict=method(*args)
        with metric_lock: membership_counts[verdict if verdict in membership_counts else 'unavailable'] += 1
        return verdict
    def count(name):
        with metric_lock: inbox_counts[name] += 1
    class Handler(BaseHTTPRequestHandler):
        def body(self):
            if not hasattr(self,'_body'):
                try: size=int(self.headers.get('Content-Length','0'))
                except ValueError: size=-1
                self._body=self.rfile.read(size) if 0 < size <= 65536 else None
            if self._body is None: raise ValueError('invalid body size')
            return self._body
        def reply(self, code, body):
            # Read an unread request body first: closing a socket with unread data resets the
            # connection on Windows, and the client then never sees the status code.
            if self.command=='POST' and not hasattr(self,'_body'):
                try: self.body()
                except ValueError: self.close_connection=True
            raw=json.dumps(body,default=str).encode()
            self.send_response(code); self.send_header('Content-Type','application/json'); self.send_header('Content-Length',str(len(raw))); self.end_headers(); self.wfile.write(raw)
        def db_unavailable(self):
            self.server.db_errors += 1
            return self.reply(503,{'error':'database_unavailable'})
        def handle_request(self):
            if self.path == '/metrics' and self.command == 'GET':
                with metric_lock:
                    raw=''.join('# TYPE registry_membership_%s_total counter\nregistry_membership_%s_total %d\n' % (k,k,v) for k,v in membership_counts.items())
                    raw+=''.join('# TYPE registry_inbox_%s_total counter\nregistry_inbox_%s_total %d\n' % (k,k,v) for k,v in inbox_counts.items())
                from containment import metrics_text
                raw=(raw+metrics_text()).encode()
                self.send_response(200); self.send_header('Content-Type','text/plain; version=0.0.4'); self.send_header('Content-Length',str(len(raw))); self.end_headers(); self.wfile.write(raw)
                return
            webhook=re.fullmatch(r'/v1/webhooks/([\w-]+)',self.path)
            if webhook and self.command=='POST':
                return self.webhook(webhook.group(1))
            message=re.fullmatch(r'/v1/messages/([\w-]+)/([\w-]+)',self.path)
            if message and self.command=='GET':
                return self.message_lookup(*message.groups())
            match=re.fullmatch(r'/v1/tenants/([\w-]+)/projects/([\w-]+)/(occurrences|bugs/([\w-]+)(/axes)?|decisions)',self.path)
            if not match: return self.reply(404,{'error':'not_found'})
            tenant, project, route, bug, axes_route = match.groups()
            allowed = {'occurrences':('POST',),'decisions':('POST',)}.get(route, ('GET','POST') if axes_route else ('GET',))
            if self.command not in allowed: return self.reply(404,{'error':'not_found'})
            if route == 'occurrences': return self.occurrence(tenant, project)
            principal=authorize(verifier,self,tenant,project)
            if isinstance(principal,Deny):
                if principal.reason == 'forbidden': return self.reply(404,{'error':'not_found'})
                return self.reply(503 if principal.reason in UNAVAILABLE else 401,{'error':principal.reason})
            store=Registry(dsn,tenant,project)
            try:
                if route == 'decisions': return self.decision(store, principal)
                bug=_uuid(bug)
                if membership is None: return self.reply(503,{'error':'membership_unavailable'})
                if not store.get(bug): return self.reply(404,{'error':'not_found'})
                verdict=member_check(membership.any_member,principal.actor,store.bound_channels(bug))
                if verdict == DENY: return self.reply(404,{'error':'not_found'})
                if verdict != ALLOW: return self.reply(503,{'error':'membership_unavailable'})
                if axes_route and self.command == 'POST': return self.observation(store, principal, bug)
                if axes_route:
                    axes=store.axes(bug)
                    for axis in axes:
                        axis['confirmed']=not axis['details'].get('needs_reconcile',False)
                        if not axis['confirmed']: axis['state']=None
                    return self.reply(200,{'axes':axes})
                result=store.get(bug)
                return self.reply(200,result) if result else self.reply(404,{'error':'not_found'})
            except Conflict as exc: return self.reply(409,exc.body)
            except NotFound: return self.reply(404,{'error':'not_found'})
            except (ValueError,KeyError,TypeError): return self.reply(400,{'error':'invalid_request'})
            except psycopg.Error: return self.db_unavailable()
        def webhook(self, source):
            try:
                body=self.body()
                delivery=self.headers.get('X-Delivery-Id','')
                if not delivery: raise ValueError('delivery id required')
                if source in inbox.CONTRACT_SOURCES:
                    status,result=inbox.accept(dsn,source,delivery,self.headers.get('X-Timestamp',''),body,self.headers.get('X-Signature',''),ingest_processor)
                    outcome=result.get('result')
                    count(outcome if outcome in inbox_counts else 'processed')
                    if result.get('reason') in ('event_time_in_future','event_outside_retention_window'): count('event_time_rejected')
                    return self.reply(status,result)
                # Raw path for sources outside the contract: the body is stored as signed, pending
                # for inbox.replay_pending, with no envelope, identity or dead letter.
                result=receive(dsn,source,delivery,self.headers.get('X-Timestamp',''),body,self.headers.get('X-Signature',''),lambda db,scope: {'accepted':True,'processing':'pending'})
                count('raw')
                return self.reply(200,result)
            except DeliveryConflict: return self.reply(409,{'error':'delivery_conflict'})
            except PermissionError: return self.reply(403,{'error':'forbidden'})
            except (ValueError,TypeError): return self.reply(400,{'error':'invalid_request'})
            except psycopg.Error: return self.db_unavailable()
            except Exception:
                log.exception('inbox delivery failed before commit')
                return self.reply(503,{'error':'inbox_unavailable'})
        def occurrence(self, tenant, project):
            try:
                body=self.body()
                ingest_tenant,ingest_project,_source=ingest_scope(self,body)
            except ValueError: return self.reply(401,{'error':'unauthenticated'})
            except PermissionError as exc:
                return self.reply(403 if str(exc) == 'forbidden' else 401,{'error':str(exc)})
            if (ingest_tenant,ingest_project) != (tenant,project): return self.reply(403,{'error':'forbidden'})
            try:
                data=json.loads(body)
                if not isinstance(data,dict) or set(data) - {'source','key','signature','observed_at','environment'}: raise ValueError('invalid occurrence')
                observed_at=data.get('observed_at')
                if observed_at is not None and (isinstance(observed_at,bool) or not isinstance(observed_at,(int,float))): raise ValueError('invalid observed_at')
                result=Registry(dsn,tenant,project).occurrence(data['source'],data['key'],data['signature'],observed_at,data.get('environment',''))
                return self.reply(201,result)
            except (OccurrenceRejected,ValueError,KeyError,TypeError): return self.reply(400,{'error':'invalid_request'})
            except psycopg.Error: return self.db_unavailable()
        def remembered(self, db, store, principal, route, subject, key, body_hash):
            """The stored response of this idempotency key, a conflict, or None for a new key."""
            scope=(store.tenant_id,store.project_id,principal.actor,route,subject,key)
            db.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,0))',('|'.join(('idempotency',*scope)),))
            row=db.execute('SELECT body_hash,response FROM idempotency_keys WHERE tenant_id=%s AND project_id=%s AND principal=%s AND route=%s AND subject=%s AND idempotency_key=%s',scope).fetchone()
            if row is None: return None
            if row['body_hash'] != body_hash:
                raise Conflict({'code':'idempotency_conflict','existing_decision':None} if route == 'decisions' else {'code':'idempotency_conflict'})
            return dict(row['response'],result='duplicate')
        def remember(self, db, store, principal, route, subject, key, body_hash, response):
            db.execute('INSERT INTO idempotency_keys VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)',
                (store.tenant_id,store.project_id,principal.actor,route,subject,key,body_hash,Jsonb(response),time.time()))
        def observation(self, store, principal, bug):
            key=_idempotency_key(self)
            raw=self.body(); data=json.loads(raw)
            if not isinstance(data,dict) or set(data) - {'axis','state','client_observed_at','details'}: raise ValueError('invalid observation')
            axis,state,details=data['axis'],data['state'],data['details']
            if axis not in HUMAN_AXES or state not in STATES[axis] or not isinstance(details,dict): raise ValueError('invalid observation')
            client_time=data.get('client_observed_at')
            if client_time is not None and (isinstance(client_time,bool) or not isinstance(client_time,(int,float))): raise ValueError('invalid client time')
            body_hash=hashlib.sha256(raw).hexdigest()
            with store.connect() as db:
                stored=self.remembered(db,store,principal,'axes',bug,key,body_hash)
                if stored is not None: return self.reply(200,stored)
                # Receive time and sequence are assigned here; the client's time is kept as information.
                sequence=db.execute("SELECT nextval('human_observation_seq') AS n").fetchone()['n']
                details=dict(details, actor=principal.actor, **({'client_observed_at':client_time} if client_time is not None else {}))
                outcome=store._axis_outcome(db,bug,axis,state,'human',time.time(),sequence,details,'')
                if outcome in ('invalid','future'): raise ValueError('observation rejected')
                response={'result':'applied' if outcome in ('applied','tie_kept') else 'stale'}
                self.remember(db,store,principal,'axes',bug,key,body_hash,response)
            return self.reply(200,response)
        def decision(self, store, principal):
            raw=self.body(); data=json.loads(raw)
            if not isinstance(data,dict) or set(data) != {'occurrence_id','bug_id','decision','evidence'}: raise ValueError('invalid decision')
            occurrence_id,bug_id=_uuid(data['occurrence_id']),_uuid(data['bug_id'])
            evidence=data['evidence']
            if data['decision'] not in ('confirm','reject') or not isinstance(evidence,dict) or not isinstance(evidence.get('reason'),str) or not evidence['reason'].strip():
                raise ValueError('invalid decision')
            if membership is None: return self.reply(503,{'error':'membership_unavailable'})
            scope=(store.tenant_id,store.project_id)
            with store.connect() as db:
                occurrence=db.execute('SELECT bug_id FROM occurrences WHERE tenant_id=%s AND project_id=%s AND id=%s',(*scope,occurrence_id)).fetchone()
            if not occurrence or not store.get(bug_id): raise NotFound()
            for subject in (str(occurrence['bug_id']),bug_id):
                verdict=member_check(membership.any_member,principal.actor,store.bound_channels(subject))
                if verdict == DENY: raise NotFound()
                if verdict != ALLOW: return self.reply(503,{'error':'membership_unavailable'})
            key=_idempotency_key(self)
            body_hash=hashlib.sha256(raw).hexdigest()
            with store.connect() as db:
                stored=self.remembered(db,store,principal,'decisions',occurrence_id,key,body_hash)
                if stored is not None: return self.reply(200,stored)
                # Hold the occurrence row so a concurrent decision cannot slip between check and write.
                db.execute('SELECT 1 FROM occurrences WHERE tenant_id=%s AND project_id=%s AND id=%s FOR UPDATE',(*scope,occurrence_id))
                existing=db.execute("""SELECT occurrence_id,bug_id,decision,evidence,actor FROM candidates WHERE tenant_id=%s AND project_id=%s AND occurrence_id=%s
                    AND (decision='confirm' OR (bug_id=%s AND decision IS NOT NULL)) ORDER BY decision='confirm' DESC LIMIT 1""",(*scope,occurrence_id,bug_id)).fetchone()
                if existing is not None:
                    raise Conflict({'code':'already_decided','existing_decision':self.visible_decision(store,principal,existing,bug_id)})
                try:
                    store._decide(db,occurrence_id,bug_id,data['decision'],evidence,principal,expected_occurrence_bug=occurrence['bug_id'])
                except ValueError as exc:
                    if str(exc) in ('occurrence unavailable','candidate unavailable'): raise NotFound()
                    if str(exc) == 'occurrence already confirmed': raise Conflict({'code':'already_decided','existing_decision':None})
                    raise
                response={'result':'applied'}
                self.remember(db,store,principal,'decisions',occurrence_id,key,body_hash,response)
            return self.reply(200,response)
        def visible_decision(self, store, principal, row, checked_bug):
            """The existing decision, only when its bug is readable by the caller (else null)."""
            if str(row['bug_id']) != checked_bug and member_check(membership.any_member,principal.actor,store.bound_channels(str(row['bug_id']))) != ALLOW:
                return None
            return {'occurrence_id':str(row['occurrence_id']),'bug_id':str(row['bug_id']),'decision':row['decision'],
                    'evidence':row['evidence'] or {},'actor':row['actor'] or ''}
        def message_lookup(self, channel, event):
            """Bindings of one Buzz message, for a current member of its channel. Scope comes from
            the channel on the server; a principal of another scope gets the same 404."""
            if verifier is None or membership is None: return self.reply(503,{'error':'membership_unavailable'})
            try: principal=verifier.verify(self)
            except Exception: return self.reply(503,{'error':'verifier_unavailable'})
            if isinstance(principal,Deny):
                return self.reply(503 if principal.reason in UNAVAILABLE else 401,{'error':principal.reason})
            if not isinstance(principal,Principal): return self.reply(503,{'error':'verifier_invalid'})
            try: scope=resolve_channel(dsn,channel)
            except psycopg.Error: return self.db_unavailable()
            if scope is None or scope != (principal.tenant_id,principal.project_id): return self.reply(404,{'error':'not_found'})
            verdict=member_check(membership.member,principal.actor,channel)
            if verdict == DENY: return self.reply(404,{'error':'not_found'})
            if verdict != ALLOW: return self.reply(503,{'error':'membership_unavailable'})
            bugs=Registry(dsn,*scope).message_bugs(channel,event)
            return self.reply(200,{'bindings':[{'tenant_id':scope[0],'project_id':scope[1],'bug_id':b} for b in bugs]})
        do_GET=handle_request
        do_POST=handle_request
        def log_message(self,*args): pass
    server=ThreadingHTTPServer(('127.0.0.1',port),Handler)
    server.db_errors=0
    return server

def build_runtime_from_env(environ=None, dsn=None):
    """(verifier, membership) for the served process, from the environment.

    - REGISTRY_RELAY_ORIGIN unset: (None, None); every client route then answers 503.
    - REGISTRY_RELAY_ORIGIN set: a served NIP-98 verifier bound to that origin and
      REGISTRY_PATH_PREFIX (default /bug-registry/), with replay keys in the registry database,
      and a MembershipAuthority asking the relay at that origin, signed with REGISTRY_SERVICE_KEY
      (64 hex characters). The relay is reached at REGISTRY_RELAY_ADDRESS, which defaults to the
      origin host when that is an IP address; REGISTRY_MEMBERSHIP_TIMEOUT defaults to 1 second.
    - origin set but REGISTRY_SERVICE_KEY empty: a startup warning and no membership authority, so
      every bug read, human write and message lookup answers 503.
    A malformed setting raises ValueError, so the process does not start half-configured.
    """
    env = os.environ if environ is None else environ
    origin = env.get('REGISTRY_RELAY_ORIGIN', '').strip()
    if not origin:
        log.warning('REGISTRY_RELAY_ORIGIN is not set: client routes answer 503')
        return None, None
    import ipaddress
    from urllib.parse import urlsplit
    from served_identity import ServedVerifier
    from membership import MembershipAuthority
    dsn = dsn or env.get('REGISTRY_DATABASE_URL', '')
    if not dsn: raise ValueError('REGISTRY_DATABASE_URL required for the replay store')
    verifier = ServedVerifier(dsn, origin, env.get('REGISTRY_PATH_PREFIX', '/bug-registry/'))
    service_key = env.get('REGISTRY_SERVICE_KEY', '').strip()
    if not service_key:
        log.warning('REGISTRY_SERVICE_KEY is empty: membership is unavailable and client routes answer 503')
        return verifier, None
    if not re.fullmatch(r'[0-9a-fA-F]{64}', service_key): raise ValueError('REGISTRY_SERVICE_KEY must be 64 hex characters')
    from identity.membership_http import MembershipClient
    address = env.get('REGISTRY_RELAY_ADDRESS', '').strip()
    if not address:
        host = urlsplit(origin).hostname or ''
        try: ipaddress.ip_address(host)
        except ValueError: raise ValueError('REGISTRY_RELAY_ADDRESS required when the relay origin host is a name')
        address = host
    timeout = float(env.get('REGISTRY_MEMBERSHIP_TIMEOUT', '1.0'))
    client = MembershipClient(origin, address, timeout, bytes.fromhex(service_key))
    return verifier, MembershipAuthority(client, origin)


def purge_replay_forever(verifier, interval=60.0, stop=None):
    """Bounded purge of expired NIP-98 replay keys, one batch per interval."""
    stop = stop or threading.Event()
    while not stop.wait(interval):
        try: verifier.replay.purge()
        except Exception: log.exception('replay purge failed')


if __name__ == '__main__':
    logging.basicConfig(level=logging.INFO)
    _verifier, _membership = build_runtime_from_env()
    if _verifier is not None:
        threading.Thread(target=purge_replay_forever, args=(_verifier,), daemon=True).start()
    make_server(
        os.environ['REGISTRY_DATABASE_URL'],
        verifier=_verifier,
        port=int(os.environ.get('REGISTRY_PORT', '56203')),
        membership=_membership,
    ).serve_forever()
