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
from urllib.parse import parse_qs, urlsplit
import inbox
from registry import Registry, OccurrenceRejected, resolve_channel
from security import authorize, authenticate_webhook, Deny, Principal
from inbox import receive, DeliveryConflict
from domain.lifecycle import STATES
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


def make_server(dsn, verifier=None, port=0, membership=None, ingest_processor=None, issue_permission=None, issue_client=None, claim_permission=None, runtime_metrics=None, membership_wrapped=False):
    """membership is a membership.MembershipAuthority. With one, a bug read or a human write needs
    current membership of a channel bound to the bug (404 when none, 503 when the relay does not
    answer), and /v1/messages/{channel}/{event} is served. Without one, those routes answer 503.
    ingest_processor(db, scope, source, body), when given, processes a new contract delivery inside
    its inbox transaction; without it the receipt stays pending for inbox.replay_pending."""
    from api.runtime_metrics import RuntimeMetrics
    metrics=runtime_metrics or RuntimeMetrics()
    if not membership_wrapped:membership=metrics.wrap(membership)
    member_check=metrics.member_check
    count=metrics.count
    inbox_counts=metrics.inbox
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
            self.send_response(code); self.send_header('Content-Type','application/json'); self.send_header('Cache-Control','no-store'); self.send_header('Content-Length',str(len(raw))); self.end_headers(); self.wfile.write(raw)
        def db_unavailable(self):
            self.server.db_errors += 1
            return self.reply(503,{'error':'database_unavailable'})
        def handle_request(self):
            if self.path == '/v1/gui-auth-config' and self.command == 'GET':
                if membership is None or not hasattr(membership, 'member_with_proof'):
                    return self.reply(404, {'error': 'not_found'})
                return self.reply(200, {'relay_origin': membership.origin})
            if self.path == '/metrics' and self.command == 'GET':
                raw=metrics.render()
                self.send_response(200); self.send_header('Content-Type','text/plain; version=0.0.4'); self.send_header('Content-Length',str(len(raw))); self.end_headers(); self.wfile.write(raw)
                return
            webhook=re.fullmatch(r'/v1/webhooks/([\w-]+)',self.path)
            if self.path == '/v1/integrations/gitlab-issue-link' and self.command == 'POST':
                return self.gitlab_issue_link()
            if self.path == '/v1/integrations/issue-dispatch-claim' and self.command == 'POST':
                return self.issue_dispatch_claim()
            if self.path == '/v1/integrations/issue-dispatch-authorize' and self.command == 'POST':
                return self.issue_dispatch_authorize()
            if self.path == '/v1/integrations/goclaw-mcp-observation' and self.command == 'POST':
                return self.mcp_observation()
            if self.path == '/v1/integrations/goclaw-callback' and self.command == 'POST':
                return self.goclaw_callback()
            operator_link=re.fullmatch(r'/v1/tenants/([\w-]+)/projects/([\w-]+)/channels/([\w-]+)/bugs/([\w-]+)/issue-links',self.path)
            if operator_link and self.command=='POST':return self.operator_issue_link(*operator_link.groups())
            observation_confirm=re.fullmatch(r'/v1/tenants/([\w-]+)/projects/([\w-]+)/channels/([\w-]+)/bugs/([\w-]+)/observations/confirm',self.path)
            if observation_confirm and self.command=='POST':return self.operator_observation_confirm(*observation_confirm.groups())
            claim_release=re.fullmatch(r'/v1/tenants/([\w-]+)/projects/([\w-]+)/channels/([\w-]+)/bugs/([\w-]+)/claims/([\w-]+)/release',self.path)
            if claim_release and self.command=='POST':return self.operator_claim_release(*claim_release.groups())
            if webhook and self.command=='POST':
                if webhook.group(1) == 'gitlab-native': return self.gitlab_native_webhook()
                if webhook.group(1) == 'gitlab_native': return self.reply(404,{'error':'not_found'})
                return self.webhook(webhook.group(1))
            annotation=re.fullmatch(r'/v1/tenants/([\w-]+)/projects/([\w-]+)/alerts/annotate',self.path)
            if annotation and self.command=='POST': return self.annotation(*annotation.groups())
            message=re.fullmatch(r'/v1/messages/([\w-]+)/([\w-]+)',self.path)
            if message and self.command=='GET':
                return self.message_lookup(*message.groups())
            gui_snapshot=re.fullmatch(r'/v1/tenants/([\w-]+)/projects/([\w-]+)/channels/([\w-]+)/bugs/([\w-]+)/snapshot',self.path)
            if gui_snapshot and self.command=='GET':
                tenant,project,channel,bug=gui_snapshot.groups()
                principal=authorize(verifier,self,tenant,project)
                if isinstance(principal,Deny):
                    if principal.reason == 'forbidden': return self.reply(404,{'error':'not_found'})
                    return self.reply(503 if principal.reason in UNAVAILABLE else 401,{'error':principal.reason})
                if membership is None: return self.reply(503,{'error':'membership_unavailable'})
                try:
                    from registry import resolve_channel
                    from status_message.snapshot import read_snapshot
                    if resolve_channel(dsn,channel)!=(tenant,project): return self.reply(404,{'error':'not_found'})
                    verdict=(member_check(membership.member_with_proof,principal.actor,channel,self.headers)
                             if hasattr(membership,'member_with_proof')
                             else member_check(membership.any_member,principal.actor,[channel]))
                    if verdict == DENY: return self.reply(404,{'error':'not_found'})
                    if verdict != ALLOW: return self.reply(503,{'error':'membership_unavailable'})
                    store=Registry(dsn,tenant,project); bug=_uuid(bug)
                    # List entries are canonical; bindings can still point at an
                    # older merged bug. Authorize only through this channel's
                    # bindings after resolving both sides to the canonical bug.
                    with store.connect() as db:
                        visible=db.execute('''SELECT 1 FROM message_bindings m
                            WHERE m.tenant_id=%s AND m.project_id=%s AND m.channel_id=%s
                            AND status_canonical(m.tenant_id,m.project_id,m.bug_id)=
                                status_canonical(m.tenant_id,m.project_id,%s::uuid)
                            LIMIT 1''',(tenant,project,channel,bug)).fetchone()
                    if not visible: return self.reply(404,{'error':'not_found'})
                    result=read_snapshot(store,bug,channel_id=channel)
                    if not result: return self.reply(404,{'error':'not_found'})
                    for axis in result['axes'].values():
                        if axis.get('needs_reconcile',False): axis['state']=None
                    return self.reply(200,result)
                except (ValueError,TypeError): return self.reply(400,{'error':'invalid_request'})
                except psycopg.Error: return self.db_unavailable()
            target = urlsplit(self.path)
            bug_list=re.fullmatch(r'/v1/tenants/([\w-]+)/projects/([\w-]+)/channels/([\w-]+)/bugs',target.path)
            if bug_list and self.command=='GET':
                tenant,project,channel=bug_list.groups()
                try:
                    params=parse_qs(target.query,keep_blank_values=True,strict_parsing=True)
                    if set(params)-{'limit','before'} or any(len(v)!=1 for v in params.values()): raise ValueError()
                    limit_text=params.get('limit',['100'])[0]; before_text=params.get('before',[None])[0]
                    if not re.fullmatch(r'[1-9][0-9]{0,2}',limit_text): raise ValueError()
                    limit=int(limit_text)
                    if limit>100 or (before_text is not None and not re.fullmatch(r'[1-9][0-9]{0,17}',before_text)): raise ValueError()
                    before=int(before_text) if before_text else 9223372036854775807
                except ValueError: return self.reply(400,{'error':'invalid_request'})
                principal=authorize(verifier,self,tenant,project)
                if isinstance(principal,Deny):
                    if principal.reason == 'forbidden': return self.reply(404,{'error':'not_found'})
                    return self.reply(503 if principal.reason in UNAVAILABLE else 401,{'error':principal.reason})
                if membership is None: return self.reply(503,{'error':'membership_unavailable'})
                try:
                    store=Registry(dsn,tenant,project)
                    from registry import resolve_channel
                    if resolve_channel(dsn,channel)!=(tenant,project): return self.reply(404,{'error':'not_found'})
                    verdict=(member_check(membership.member_with_proof,principal.actor,channel,self.headers)
                             if hasattr(membership,'member_with_proof')
                             else member_check(membership.any_member,principal.actor,[channel]))
                    if verdict == DENY: return self.reply(404,{'error':'not_found'})
                    if verdict != ALLOW: return self.reply(503,{'error':'membership_unavailable'})
                    from api.channel_list import list_channel
                    return self.reply(200,list_channel(store,tenant,project,channel,before,limit))
                except psycopg.Error: return self.db_unavailable()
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
        def goclaw_callback(self):
            from api.goclaw_http_boundary import goclaw_callback
            status,result=goclaw_callback(dsn,self.headers,self.body)
            if result.get('error')=='database_unavailable':self.server.db_errors+=1
            return self.reply(status,result)
        def mcp_observation(self):
            from api.goclaw_http_boundary import mcp_observation
            status,result=mcp_observation(dsn,self.headers,self.body)
            if result.get('error')=='database_unavailable':self.server.db_errors+=1
            return self.reply(status,result)
        def _operator_operations(self):
            from api.operator_operations import OperatorOperations
            return OperatorOperations(dsn,verifier,membership,issue_permission,issue_client,claim_permission,member_check,self.headers,self.body,self.command,self.path)
        def _operator_shared(self,name,*args):
            status,result=getattr(self._operator_operations(),name)(*args)
            if result.get('error')=='database_unavailable':self.server.db_errors+=1
            return self.reply(status,result)
        def operator_claim_release(self,*args):return self._operator_shared('operator_claim_release',*args)
        def operator_observation_confirm(self,*args):return self._operator_shared('operator_observation_confirm',*args)
        def operator_issue_link(self,*args):return self._operator_shared('operator_issue_link',*args)
        def issue_dispatch_claim(self):
            from api.issue_dispatch_http import issue_dispatch_claim
            return self._dispatch_shared(issue_dispatch_claim)
        def issue_dispatch_authorize(self):
            from api.issue_dispatch_http import issue_dispatch_authorize
            return self._dispatch_shared(issue_dispatch_authorize)
        def _dispatch_shared(self, operation):
            try: body=self.body()
            except ValueError: body=None
            status,result=operation(dsn,self.headers,body)
            if result.get('error')=='database_unavailable':self.server.db_errors+=1
            return self.reply(status,result)
        def gitlab_issue_link(self):
            from api.gitlab_issue_http import gitlab_issue_link
            status,result=gitlab_issue_link(dsn,self.headers,self.body)
            return self.reply(status,result)

        def gitlab_native_webhook(self):
            from api.gitlab_native_inbox import receive as receive_native
            try:
                headers=[]
                for name in ('X-Gitlab-Token','X-Gitlab-Event-UUID','X-Gitlab-Event'):
                    values=self.headers.get_all(name) or []
                    if len(values)!=1: raise PermissionError('headers')
                    headers.append(values[0])
                result=receive_native(dsn,*headers,self.body())
                return self.reply(200,result)
            except LookupError: return self.reply(404,{'error':'not_found'})
            except DeliveryConflict: return self.reply(409,{'error':'delivery_conflict'})
            except PermissionError: return self.reply(403,{'error':'forbidden'})
            except (ValueError,TypeError): return self.reply(400,{'error':'invalid_request'})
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
        def annotation(self, tenant, project):
            try:
                body = self.body()
                ingest_tenant, ingest_project, source = ingest_scope(self, body)
            except ValueError: return self.reply(401, {'error': 'unauthenticated'})
            except PermissionError as exc:
                return self.reply(403 if str(exc) == 'forbidden' else 401, {'error': str(exc)})
            if (ingest_tenant, ingest_project) != (tenant, project): return self.reply(403, {'error': 'forbidden'})
            environment = os.environ.get('REGISTRY_INGEST_' + source.upper() + '_ENVIRONMENT', '').strip()
            if not environment: return self.reply(503, {'error': 'environment_unavailable'})
            try:
                data = json.loads(body)
            except (ValueError, TypeError): return self.reply(400, {'error': 'invalid_request'})
            from api.alert_annotation import annotate
            gui_origin = os.environ.get('REGISTRY_GUI_ORIGIN', '').strip()
            gui_channel = os.environ.get('REGISTRY_GUI_CHANNEL_ID', '').strip()
            status, result = annotate(Registry(dsn, tenant, project), data, environment=environment,
                                      gui_origin=gui_origin, gui_channel=gui_channel)
            return self.reply(status, result)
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
        def _human_operations(self):
            from api.human_operations import HumanOperations
            return HumanOperations(self.body(),self.headers,membership,member_check)
        def observation(self,store,principal,bug):
            status,result=self._human_operations().observation(store,principal,bug)
            return self.reply(status,result)
        def decision(self,store,principal):
            status,result=self._human_operations().decision(store,principal)
            return self.reply(status,result)
        def message_lookup(self, channel, event):
            from api.message_lookup import lookup
            class CountedMembership:
                def member(_self, actor, target): return member_check(membership.member, actor, target)
            authority=CountedMembership() if membership is not None else None
            status,result=lookup(dsn,verifier,authority,self,channel,event)
            if result.get('error')=='database_unavailable':self.server.db_errors += 1
            return self.reply(status,result)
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
    client_origin = env.get('REGISTRY_GUI_PUBLIC_ORIGIN', '').strip() or origin
    verifier = ServedVerifier(dsn, client_origin, env.get('REGISTRY_PATH_PREFIX', '/bug-registry/'))
    if env.get('REGISTRY_MEMBERSHIP_MODE', '').strip() == 'viewer':
        from identity.viewer_membership import ViewerMembership
        return verifier, ViewerMembership(origin, env.get('REGISTRY_RELAY_PUBKEY', '').strip(),
                                          float(env.get('REGISTRY_MEMBERSHIP_TIMEOUT', '1.0')))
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
    from identity.claim_authority import from_env as claim_authority_from_env
    _claim_authority = claim_authority_from_env(os.environ)
    from infrastructure.gitlab.operator_permission import from_env as issue_authority_from_env
    _issue_permission, _issue_client = issue_authority_from_env(os.environ)
    if _issue_permission is not None and (_verifier is None or _membership is None or not hasattr(_membership,'member_with_proof')):
        raise ValueError('issue linking requires viewer-signed membership and verifier')
    if _claim_authority is not None and (_verifier is None or _membership is None or not hasattr(_membership,'member_with_proof')):
        raise ValueError('claim release requires viewer-signed membership and verifier')
    if _verifier is not None:
        threading.Thread(target=purge_replay_forever, args=(_verifier,), daemon=True).start()
    make_server(
        os.environ['REGISTRY_DATABASE_URL'],
        verifier=_verifier,
        port=int(os.environ.get('REGISTRY_PORT', '56203')),
        membership=_membership,
        claim_permission=_claim_authority,
        issue_permission=_issue_permission,
        issue_client=_issue_client,
    ).serve_forever()
