"""Opt-in FastAPI boundary with native Registry routes.

Run only on an isolated loopback interface. This application is not a drop-in
replacement for server.py and its liveness probe does not indicate readiness.
"""
import json
import os
import re
import logging
import mimetypes
from pathlib import Path
import threading
import uuid
from contextlib import asynccontextmanager
from types import SimpleNamespace
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response, RedirectResponse
from starlette.concurrency import run_in_threadpool
import psycopg
import inbox
from server import ingest_scope, UNAVAILABLE, build_runtime_from_env, purge_replay_forever
from registry import Registry, OccurrenceRejected, resolve_channel
from api.alert_annotation import annotate
from security import authorize, Deny
from membership import ALLOW, DENY
from status_message.snapshot import read_snapshot
from api.channel_list import list_channel
from api.runtime_metrics import RuntimeMetrics

log=logging.getLogger('registry.fastapi_experimental')


def raw_target(request):
    path=request.scope.get('raw_path',b'').decode('latin1')
    query=request.scope.get('query_string',b'')
    return path+('?' + query.decode('latin1') if query else '')


async def bounded_body(request):
    lengths=request.headers.getlist('content-length')
    if len(lengths)!=1 or request.headers.getlist('transfer-encoding'): raise ValueError('invalid body size')
    size=int(lengths[0])
    if not 0<size<=65536: raise ValueError('invalid body size')
    chunks=[]; length=0
    async for chunk in request.stream():
        length+=len(chunk)
        if length>size: raise ValueError('invalid body size')
        chunks.append(chunk)
    if length!=size: raise ValueError('invalid body size')
    return b''.join(chunks)


def create_app(*, dsn=None, verifier=None, membership=None, bootstrap=False, standalone_scope=None, standalone_auth=None, standalone_operator=None, standalone_tls=False, claim_permission=None, issue_permission=None, issue_client=None) -> FastAPI:
    metrics=RuntimeMetrics()
    @asynccontextmanager
    async def lifespan(app):
        nonlocal verifier, membership, claim_permission, issue_permission, issue_client
        nonlocal standalone_scope, standalone_auth, standalone_operator, standalone_tls
        stop=threading.Event(); worker=None
        if bootstrap:
            if not (dsn or os.environ.get('REGISTRY_DATABASE_URL')):
                raise ValueError('REGISTRY_DATABASE_URL required')
            if standalone_scope is None and standalone_auth is None:
                from api.standalone_bootstrap import from_env as standalone_from_env
                standalone_scope,standalone_auth,standalone_operator,standalone_tls=standalone_from_env(
                    os.environ,dsn or os.environ['REGISTRY_DATABASE_URL'])
            verifier,membership=build_runtime_from_env(dsn=dsn)
            from identity.claim_authority import from_env as claim_authority_from_env
            claim_permission=claim_authority_from_env(os.environ)
            from infrastructure.gitlab.operator_permission import from_env as issue_authority_from_env
            issue_permission,issue_client=issue_authority_from_env(os.environ)
            if issue_permission is not None and (verifier is None or membership is None or not hasattr(membership,'member_with_proof')):
                raise ValueError('issue linking requires viewer-signed membership and verifier')
            if claim_permission is not None and (verifier is None or membership is None or not hasattr(membership,'member_with_proof')):
                raise ValueError('claim release requires viewer-signed membership and verifier')
            if verifier is not None:
                worker=threading.Thread(target=purge_replay_forever,args=(verifier,),kwargs={'stop':stop},daemon=True)
                worker.start()
        membership=metrics.wrap(membership)
        try:
            yield
        finally:
            stop.set()
            if worker: await run_in_threadpool(worker.join,2)
    app = FastAPI(title='Bug Registry experimental API', docs_url=None,
                  redoc_url=None, openapi_url=None, lifespan=lifespan,
                  redirect_slashes=False)

    @app.middleware('http')
    async def reject_encoded_registry_path(request, call_next):
        # Legacy routing matches the raw request target against fixed ASCII
        # paths; ASGI routers normally decode %-escapes before matching.
        # Reject encoded Registry paths so a signed/authorized request cannot
        # be interpreted as a different legacy route after normalization.
        raw_path=request.scope.get('raw_path', b'')
        if request.url.path.startswith('/v1/') and b'%' in raw_path:
            return JSONResponse({'error':'not_found'},status_code=404,
                                headers={'Cache-Control':'no-store'})
        return await call_next(request)

    @app.exception_handler(405)
    async def unsupported_method(request, exc):
        return JSONResponse({'error':'not_found'},status_code=404,headers={'Cache-Control':'no-store'})

    @app.get('/health/live', include_in_schema=False)
    def live():
        return JSONResponse({'status': 'alive', 'mode': 'experimental'},
                            headers={'Cache-Control': 'no-store'})

    @app.get('/metrics', include_in_schema=False)
    def metrics_endpoint(request: Request):
        # Match the legacy endpoint's exact path semantics; a query is not a
        # metrics request there and must not expose counters accidentally.
        if request.url.query:
            return JSONResponse({'error': 'not_found'}, status_code=404,
                                headers={'Cache-Control': 'no-store'})
        return Response(content=metrics.render(), status_code=200,
                        headers={'Content-Type': 'text/plain; version=0.0.4'})

    @app.get('/v1/gui-auth-config')
    def gui_auth_config(request: Request):
        if request.url.query or membership is None or not hasattr(membership,'member_with_proof'):
            return JSONResponse({'error':'not_found'},status_code=404,headers={'Cache-Control':'no-store'})
        return JSONResponse({'relay_origin':membership.origin},headers={'Cache-Control':'no-store'})

    @app.get('/v1/messages/{channel}/{event}')
    async def message_lookup(request:Request,channel:str,event:str):
        def reply(status,data):
            return JSONResponse(json.loads(json.dumps(data,default=str)),status_code=status,headers={'Cache-Control':'no-store'})
        if request.url.query or not all(re.fullmatch(r'[\w-]+',v) for v in (channel,event)):
            return reply(404,{'error':'not_found'})
        class Headers:
            def get_all(self,name):return request.headers.getlist(name)
            def get(self,name,default=None):return request.headers.get(name,default)
        handler=SimpleNamespace(headers=Headers(),command='GET',path=raw_target(request))
        from api.message_lookup import lookup
        status,result=await run_in_threadpool(lookup,dsn or os.environ.get('REGISTRY_DATABASE_URL',''),verifier,membership,handler,channel,event,metrics.member_check)
        return reply(status,result)

    @app.get('/standalone/api/overview')
    async def standalone_overview(request: Request):
        status,error,_=standalone_identity(request)
        if status!=200:return standalone_reply(status,{'error':error})
        if request.url.query:return JSONResponse({'error':'not_found'},status_code=404)
        from api.standalone_queries import overview
        try:
            db,tenant,project,channel_names=standalone_scope
            value=await run_in_threadpool(overview,db,tenant,project,channel_names)
            return JSONResponse(json.loads(json.dumps(value,default=str)),headers={'Cache-Control':'no-store'})
        except Exception:return JSONResponse({'error':'registry_unavailable'},status_code=503,headers={'Cache-Control':'no-store'})

    def standalone_identity(request):
        if standalone_scope is None or standalone_auth is None:return 404,'not_found',False
        # HTTP intermediaries may disagree about which duplicate Host or
        # Authorization header is authoritative. Refuse ambiguous identities.
        if len(request.headers.getlist('host')) != 1 or len(request.headers.getlist('authorization')) > 1:
            return 400,'invalid_request',False
        return standalone_auth.authenticate(request.client.host if request.client else '',request.headers.get('host',''),
            request.headers.get('authorization',''),request.url.port)

    def standalone_reply(status,data):
        extra={'WWW-Authenticate':'Basic realm="Registry lab", charset="UTF-8"'} if status==401 else {}
        return JSONResponse(json.loads(json.dumps(data,default=str)),status_code=status,headers={'Cache-Control':'no-store',**extra})

    @app.get('/')
    async def standalone_root(request:Request):
        status,error,_=standalone_identity(request)
        if status!=200:return standalone_reply(status,{'error':error})
        target='/standalone' + ('?' + request.url.query if request.url.query else '')
        return RedirectResponse(target,status_code=302,headers={'Cache-Control':'no-store'})

    @app.get('/standalone')
    @app.get('/standalone/')
    @app.get('/assets/{asset}')
    async def standalone_assets(request:Request,asset:str=''):
        status,error,_=standalone_identity(request)
        if status!=200:return standalone_reply(status,{'error':error})
        if asset and not re.fullmatch(r'[A-Za-z0-9_.-]+',asset):return standalone_reply(404,{'error':'not_found'})
        root=Path(__file__).resolve().parents[1]/'gui'/'dist'
        path=(root/'assets'/asset) if asset else (root/'index.html')
        try: content=await run_in_threadpool(path.read_bytes)
        except OSError:return standalone_reply(404,{'error':'not_found'})
        return Response(content,media_type=mimetypes.guess_type(str(path))[0] or 'application/octet-stream',headers={
            'Cache-Control':'no-store','X-Content-Type-Options':'nosniff',
            'Content-Security-Policy':"default-src 'self'; connect-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'",
            'Referrer-Policy':'no-referrer'})

    @app.get('/standalone/api/bugs')
    async def standalone_list(request:Request):
        status,error,_=standalone_identity(request)
        if status!=200:return standalone_reply(status,{'error':error})
        from api.standalone_queries import list_parameters,list_bugs
        try:
            params={key:request.query_params.getlist(key) for key in request.query_params.keys()}
            raw,channel,search,limit=list_parameters(params)
            db,tenant,project,_=standalone_scope
            return standalone_reply(200,await run_in_threadpool(list_bugs,db,tenant,project,raw,channel,search,limit))
        except ValueError:return standalone_reply(400,{'error':'invalid_request'})
        except Exception:return standalone_reply(503,{'error':'registry_unavailable'})

    @app.get('/standalone/api/bugs/{bug}/snapshot')
    async def standalone_snapshot(request:Request,bug:str):
        status,error,is_operator=standalone_identity(request)
        if status!=200:return standalone_reply(status,{'error':error})
        if request.url.query or not re.fullmatch(r'[0-9a-f-]+',bug):return standalone_reply(404,{'error':'not_found'})
        from api.standalone_queries import snapshot as read_standalone_snapshot
        try:
            db,tenant,project,_=standalone_scope
            value=await run_in_threadpool(read_standalone_snapshot,db,tenant,project,bug,is_operator,standalone_operator is not None)
            return standalone_reply(200,value) if value else standalone_reply(404,{'error':'not_found'})
        except ValueError:return standalone_reply(400,{'error':'invalid_request'})
        except Exception:return standalone_reply(503,{'error':'registry_unavailable'})

    @app.post('/standalone/api/bugs/{bug}/solution-review')
    async def standalone_review(request:Request,bug:str):
        status,error,is_operator=standalone_identity(request)
        if status!=200:return standalone_reply(status,{'error':error})
        if not is_operator or standalone_operator is None:return standalone_reply(403,{'error':'operator_required'})
        if request.url.query or not re.fullmatch(r'[0-9a-f-]+',bug):return standalone_reply(404,{'error':'not_found'})
        host=request.headers.get('host','')
        if not standalone_auth.public_host and host not in (f'127.0.0.1:{request.url.port}',f'localhost:{request.url.port}'):
            return standalone_reply(403,{'error':'invalid_host'})
        expected=('https://' if standalone_tls else 'http://')+host
        content_types=request.headers.getlist('content-type')
        if (request.headers.getlist('origin')!=[expected] or len(content_types)!=1 or
                content_types[0].split(';')[0].strip()!='application/json'):
            return standalone_reply(403,{'error':'invalid_origin'})
        try:
            body=await bounded_body(request)
            if len(body)>4096:raise ValueError()
            data=json.loads(body)
            if not isinstance(data,dict) or set(data)!={'revision','solution_sha256','decision','reason'}:raise ValueError()
            from api.solution_review import review
            from security import Principal
            db,tenant,project,_=standalone_scope
            decision=await run_in_threadpool(review,Registry(db,tenant,project),str(uuid.UUID(bug)),data['revision'],data['solution_sha256'],data['decision'],data['reason'],Principal(tenant,project,standalone_operator))
            return standalone_reply(200,{'result':decision})
        except (ValueError,TypeError,UnicodeError):return standalone_reply(409,{'error':'review_not_allowed'})
        except Exception:return standalone_reply(503,{'error':'registry_unavailable'})

    @app.post('/v1/tenants/{tenant}/projects/{project}/alerts/annotate')
    async def annotation(request: Request, tenant: str, project: str):
        def reply(status, data):
            return JSONResponse(data, status_code=status, headers={'Cache-Control':'no-store'})
        if request.url.query or not re.fullmatch(r'[\w-]+',tenant) or not re.fullmatch(r'[\w-]+',project):
            return reply(404, {'error':'not_found'})
        try:
            body=await bounded_body(request)
            class Headers:
                def get_all(self, name): return request.headers.getlist(name)
                def get(self, name, default=None): return request.headers.get(name, default)
            ingest_tenant,ingest_project,source=ingest_scope(SimpleNamespace(headers=Headers()),body)
        except ValueError: return reply(401, {'error':'unauthenticated'})
        except PermissionError as exc:
            return reply(403 if str(exc)=='forbidden' else 401, {'error':str(exc)})
        if (ingest_tenant,ingest_project)!=(tenant,project): return reply(403,{'error':'forbidden'})
        environment=os.environ.get('REGISTRY_INGEST_'+source.upper()+'_ENVIRONMENT','').strip()
        if not environment: return reply(503,{'error':'environment_unavailable'})
        try: data=json.loads(body)
        except (ValueError,TypeError): return reply(400,{'error':'invalid_request'})
        actual_dsn=dsn or os.environ.get('REGISTRY_DATABASE_URL','')
        if not actual_dsn: return reply(503,{'error':'database_unavailable'})
        status,result=await run_in_threadpool(annotate,Registry(actual_dsn,tenant,project),data,
            environment=environment,gui_origin=os.environ.get('REGISTRY_GUI_ORIGIN','').strip(),
            gui_channel=os.environ.get('REGISTRY_GUI_CHANNEL_ID','').strip())
        return reply(status,result)

    @app.post('/v1/webhooks/gitlab-native')
    async def gitlab_native(request:Request):
        def reply(status,data):return JSONResponse(data,status_code=status,headers={'Cache-Control':'no-store'})
        if request.url.query:return reply(404,{'error':'not_found'})
        from api.gitlab_native_inbox import receive as receive_native
        try:
            values=[]
            for name in ('X-Gitlab-Token','X-Gitlab-Event-UUID','X-Gitlab-Event'):
                items=request.headers.getlist(name)
                if len(items)!=1:raise PermissionError('headers')
                values.append(items[0])
            body=await bounded_body(request)
            actual_dsn=dsn or os.environ.get('REGISTRY_DATABASE_URL','')
            if not actual_dsn:return reply(503,{'error':'database_unavailable'})
            result=await run_in_threadpool(receive_native,actual_dsn,*values,body)
            return reply(200,result)
        except LookupError:return reply(404,{'error':'not_found'})
        except inbox.DeliveryConflict:return reply(409,{'error':'delivery_conflict'})
        except PermissionError:return reply(403,{'error':'forbidden'})
        except (ValueError,TypeError):return reply(400,{'error':'invalid_request'})
        except psycopg.Error:return reply(503,{'error':'database_unavailable'})

    @app.post('/v1/webhooks/{source}')
    async def webhook(request: Request, source: str):
        def reply(status, data):
            return JSONResponse(data,status_code=status,headers={'Cache-Control':'no-store'})
        if source=='gitlab_native' or not re.fullmatch(r'[\w-]+',source) or request.url.query:
            return reply(404,{'error':'not_found'})
        try:
            body=await bounded_body(request)
            delivery=request.headers.get('X-Delivery-Id','')
            if not delivery: raise ValueError('delivery id required')
            actual_dsn=dsn or os.environ.get('REGISTRY_DATABASE_URL','')
            if not actual_dsn: return reply(503,{'error':'database_unavailable'})
            timestamp=request.headers.get('X-Timestamp',''); signature=request.headers.get('X-Signature','')
            if source in inbox.CONTRACT_SOURCES:
                status,result=await run_in_threadpool(inbox.accept,actual_dsn,source,delivery,timestamp,body,signature,None)
                outcome=result.get('result');metrics.count(outcome if outcome in metrics.inbox else 'processed')
                if result.get('reason') in ('event_time_in_future','event_outside_retention_window'):metrics.count('event_time_rejected')
                return reply(status,result)
            result=await run_in_threadpool(inbox.receive,actual_dsn,source,delivery,timestamp,body,signature,
                lambda db,scope:{'accepted':True,'processing':'pending'})
            metrics.count('raw');return reply(200,result)
        except inbox.DeliveryConflict: return reply(409,{'error':'delivery_conflict'})
        except PermissionError: return reply(403,{'error':'forbidden'})
        except (ValueError,TypeError): return reply(400,{'error':'invalid_request'})
        except psycopg.Error: return reply(503,{'error':'database_unavailable'})
        except Exception:
            log.exception('inbox delivery failed before commit')
            return reply(503,{'error':'inbox_unavailable'})

    @app.post('/v1/tenants/{tenant}/projects/{project}/occurrences')
    async def occurrence(request: Request, tenant: str, project: str):
        def reply(status,data):
            return JSONResponse(json.loads(json.dumps(data,default=str)),status_code=status,headers={'Cache-Control':'no-store'})
        if request.url.query or not all(re.fullmatch(r'[\w-]+',v) for v in (tenant,project)):
            return reply(404,{'error':'not_found'})
        try:
            body=await bounded_body(request)
            class Headers:
                def get_all(self,name):return request.headers.getlist(name)
                def get(self,name,default=None):return request.headers.get(name,default)
            ingest_tenant,ingest_project,_=ingest_scope(SimpleNamespace(headers=Headers()),body)
        except ValueError:return reply(401,{'error':'unauthenticated'})
        except PermissionError as exc:return reply(403 if str(exc)=='forbidden' else 401,{'error':str(exc)})
        if (ingest_tenant,ingest_project)!=(tenant,project):return reply(403,{'error':'forbidden'})
        def write():
            try:
                data=json.loads(body)
                if not isinstance(data,dict) or set(data)-{'source','key','signature','observed_at','environment'}:raise ValueError()
                observed=data.get('observed_at')
                if observed is not None and (isinstance(observed,bool) or not isinstance(observed,(int,float))):raise ValueError()
                actual_dsn=dsn or os.environ.get('REGISTRY_DATABASE_URL','')
                if not actual_dsn:return 503,{'error':'database_unavailable'}
                result=Registry(actual_dsn,tenant,project).occurrence(data['source'],data['key'],data['signature'],observed,data.get('environment',''))
                return 201,result
            except (OccurrenceRejected,ValueError,KeyError,TypeError):return 400,{'error':'invalid_request'}
            except psycopg.Error:return 503,{'error':'database_unavailable'}
        status,result=await run_in_threadpool(write)
        return reply(status,result)

    @app.post('/v1/integrations/issue-dispatch-claim')
    @app.post('/v1/integrations/issue-dispatch-authorize')
    async def issue_dispatch(request:Request):
        if request.url.query:return JSONResponse({'error':'not_found'},status_code=404)
        from api.issue_dispatch_http import issue_dispatch_claim,issue_dispatch_authorize
        class Headers:
            def get_all(self,name):return request.headers.getlist(name)
            def get(self,name,default=None):return request.headers.get(name,default)
        try:body=await bounded_body(request)
        except ValueError:body=None
        operation=issue_dispatch_claim if request.url.path.endswith('-claim') else issue_dispatch_authorize
        status,result=await run_in_threadpool(operation,dsn or os.environ.get('REGISTRY_DATABASE_URL',''),Headers(),body)
        return JSONResponse(json.loads(json.dumps(result,default=str)),status_code=status,headers={'Cache-Control':'no-store'})

    @app.post('/v1/integrations/goclaw-callback')
    @app.post('/v1/integrations/goclaw-mcp-observation')
    async def goclaw_ingress(request:Request):
        if request.url.query:return JSONResponse({'error':'not_found'},status_code=404)
        from api.goclaw_http_boundary import goclaw_callback,mcp_observation
        class Headers:
            def get_all(self,name):return request.headers.getlist(name)
            def get(self,name,default=None):return request.headers.get(name,default)
        try:raw=await bounded_body(request)
        except ValueError:raw=None
        def body():
            if raw is None:raise ValueError('invalid body')
            return raw
        operation=goclaw_callback if request.url.path.endswith('goclaw-callback') else mcp_observation
        status,result=await run_in_threadpool(operation,dsn or os.environ.get('REGISTRY_DATABASE_URL',''),Headers(),body)
        return JSONResponse(json.loads(json.dumps(result,default=str)),status_code=status,headers={'Cache-Control':'no-store'})

    @app.post('/v1/integrations/gitlab-issue-link')
    async def gitlab_link(request:Request):
        if request.url.query:return JSONResponse({'error':'not_found'},status_code=404)
        from api.gitlab_issue_http import gitlab_issue_link
        class Headers:
            def get_all(self,name):return request.headers.getlist(name)
            def get(self,name,default=None):return request.headers.get(name,default)
        try:raw=await bounded_body(request)
        except ValueError:raw=None
        def body():
            if raw is None:raise ValueError('invalid body')
            return raw
        status,result=await run_in_threadpool(gitlab_issue_link,dsn or os.environ.get('REGISTRY_DATABASE_URL',''),Headers(),body)
        return JSONResponse(json.loads(json.dumps(result,default=str)),status_code=status,headers={'Cache-Control':'no-store'})

    @app.post('/v1/tenants/{tenant}/projects/{project}/decisions')
    @app.post('/v1/tenants/{tenant}/projects/{project}/bugs/{bug}/axes')
    async def human_write(request:Request,tenant:str,project:str,bug:str | None=None):
        def reply(status,data):return JSONResponse(json.loads(json.dumps(data,default=str)),status_code=status,headers={'Cache-Control':'no-store'})
        values=(tenant,project) if bug is None else (tenant,project,bug)
        if request.url.query or not all(re.fullmatch(r'[\w-]+',v) for v in values):return reply(404,{'error':'not_found'})
        try:body=await bounded_body(request)
        except ValueError:body=None
        class Headers:
            def get_all(self,name):return request.headers.getlist(name)
            def get(self,name,default=None):return request.headers.get(name,default)
        class Handler:
            headers=Headers();command='POST';path=raw_target(request)
            def body(self):
                if body is None:raise ValueError('invalid body')
                return body
        handler=Handler()
        def write():
            principal=authorize(verifier,handler,tenant,project)
            if isinstance(principal,Deny):
                return (404,{'error':'not_found'}) if principal.reason=='forbidden' else (503 if principal.reason in UNAVAILABLE else 401,{'error':principal.reason})
            actual_dsn=dsn or os.environ.get('REGISTRY_DATABASE_URL','')
            if not actual_dsn:return 503,{'error':'database_unavailable'}
            from server import NotFound,Conflict
            from api.human_operations import HumanOperations
            try:
                if body is None:raise ValueError()
                store=Registry(actual_dsn,tenant,project)
                if bug is not None:
                    target=str(uuid.UUID(bug))
                    if membership is None:return 503,{'error':'membership_unavailable'}
                    if not store.get(target):return 404,{'error':'not_found'}
                    verdict=metrics.member_check(membership.any_member,principal.actor,store.bound_channels(target))
                    if verdict==DENY:return 404,{'error':'not_found'}
                    if verdict!=ALLOW:return 503,{'error':'membership_unavailable'}
                operations=HumanOperations(body,handler.headers,membership,metrics.member_check)
                return operations.decision(store,principal) if bug is None else operations.observation(store,principal,target)
            except Conflict as exc:return 409,exc.body
            except NotFound:return 404,{'error':'not_found'}
            except (ValueError,KeyError,TypeError):return 400,{'error':'invalid_request'}
            except psycopg.Error:return 503,{'error':'database_unavailable'}
        status,result=await run_in_threadpool(write)
        return reply(status,result)

    @app.post('/v1/tenants/{tenant}/projects/{project}/channels/{channel}/bugs/{bug}/issue-links')
    @app.post('/v1/tenants/{tenant}/projects/{project}/channels/{channel}/bugs/{bug}/observations/confirm')
    @app.post('/v1/tenants/{tenant}/projects/{project}/channels/{channel}/bugs/{bug}/claims/{claim_id}/release')
    async def operator_action(request:Request,tenant:str,project:str,channel:str,bug:str,claim_id:str | None=None):
        def reply(status,data):return JSONResponse(json.loads(json.dumps(data,default=str)),status_code=status,headers={'Cache-Control':'no-store'})
        values=(tenant,project,channel,bug) if claim_id is None else (tenant,project,channel,bug,claim_id)
        if request.url.query or not all(re.fullmatch(r'[\w-]+',v) for v in values):return reply(404,{'error':'not_found'})
        try:raw=await bounded_body(request)
        except ValueError:raw=None
        def body():
            if raw is None:raise ValueError('invalid body')
            return raw
        class Headers:
            def get_all(self,name):return request.headers.getlist(name)
            def get(self,name,default=None):return request.headers.get(name,default)
        from api.operator_operations import OperatorOperations
        operation=OperatorOperations(dsn or os.environ.get('REGISTRY_DATABASE_URL',''),verifier,membership,
            issue_permission,issue_client,claim_permission,metrics.member_check,Headers(),body,'POST',raw_target(request))
        if claim_id is not None:name='operator_claim_release';args=(tenant,project,channel,bug,claim_id)
        elif request.url.path.endswith('/issue-links'):name='operator_issue_link';args=(tenant,project,channel,bug)
        else:name='operator_observation_confirm';args=(tenant,project,channel,bug)
        status,result=await run_in_threadpool(getattr(operation,name),*args)
        return reply(status,result)

    @app.get('/v1/tenants/{tenant}/projects/{project}/bugs/{bug}')
    @app.get('/v1/tenants/{tenant}/projects/{project}/bugs/{bug}/axes')
    async def read_bug(request:Request,tenant:str,project:str,bug:str):
        def reply(status,data):return JSONResponse(json.loads(json.dumps(data,default=str)),status_code=status,headers={'Cache-Control':'no-store'})
        if request.url.query or not all(re.fullmatch(r'[\w-]+',v) for v in (tenant,project,bug)):return reply(404,{'error':'not_found'})
        class Headers:
            def get_all(self,name):return request.headers.getlist(name)
            def get(self,name,default=None):return request.headers.get(name,default)
        handler=SimpleNamespace(headers=Headers(),command='GET',path=raw_target(request))
        def read():
            principal=authorize(verifier,handler,tenant,project)
            if isinstance(principal,Deny):
                return (404,{'error':'not_found'}) if principal.reason=='forbidden' else (503 if principal.reason in UNAVAILABLE else 401,{'error':principal.reason})
            try:
                store=Registry(dsn or os.environ.get('REGISTRY_DATABASE_URL',''),tenant,project);target=str(uuid.UUID(bug))
                if membership is None:return 503,{'error':'membership_unavailable'}
                if not store.get(target):return 404,{'error':'not_found'}
                verdict=metrics.member_check(membership.any_member,principal.actor,store.bound_channels(target))
                if verdict==DENY:return 404,{'error':'not_found'}
                if verdict!=ALLOW:return 503,{'error':'membership_unavailable'}
                if request.url.path.endswith('/axes'):
                    axes=store.axes(target)
                    for axis in axes:
                        axis['confirmed']=not axis['details'].get('needs_reconcile',False)
                        if not axis['confirmed']:axis['state']=None
                    return 200,{'axes':axes}
                value=store.get(target)
                return (200,value) if value else (404,{'error':'not_found'})
            except (ValueError,KeyError,TypeError):return 400,{'error':'invalid_request'}
            except psycopg.Error:return 503,{'error':'database_unavailable'}
        status,result=await run_in_threadpool(read)
        return reply(status,result)

    @app.get('/v1/tenants/{tenant}/projects/{project}/channels/{channel}/bugs')
    async def channel_list(request: Request, tenant: str, project: str, channel: str):
        def reply(status,data):
            return JSONResponse(json.loads(json.dumps(data,default=str)),status_code=status,headers={'Cache-Control':'no-store'})
        if not all(re.fullmatch(r'[\w-]+',v) for v in (tenant,project,channel)):
            return reply(404,{'error':'not_found'})
        query=request.query_params
        try:
            if set(query.keys())-{'limit','before'} or any(len(query.getlist(k))!=1 for k in query.keys()):raise ValueError()
            limit_text=query.get('limit','100');before_text=query.get('before')
            if not re.fullmatch(r'[1-9][0-9]{0,2}',limit_text):raise ValueError()
            limit=int(limit_text)
            if limit>100 or (before_text is not None and not re.fullmatch(r'[1-9][0-9]{0,17}',before_text)):raise ValueError()
            before=int(before_text) if before_text else 9223372036854775807
        except ValueError:return reply(400,{'error':'invalid_request'})
        class Headers:
            def get_all(self,name):return request.headers.getlist(name)
            def get(self,name,default=None):return request.headers.get(name,default)
        headers=Headers()
        # Verifier signs the full path including the original query string.
        handler=SimpleNamespace(headers=headers,command='GET',path=raw_target(request))
        def read():
            principal=authorize(verifier,handler,tenant,project)
            if isinstance(principal,Deny):
                return (404,{'error':'not_found'}) if principal.reason=='forbidden' else (503 if principal.reason in UNAVAILABLE else 401,{'error':principal.reason})
            if membership is None:return 503,{'error':'membership_unavailable'}
            actual_dsn=dsn or os.environ.get('REGISTRY_DATABASE_URL','')
            if not actual_dsn:return 503,{'error':'database_unavailable'}
            try:
                if resolve_channel(actual_dsn,channel)!=(tenant,project):return 404,{'error':'not_found'}
                verdict=(metrics.member_check(membership.member_with_proof,principal.actor,channel,headers) if hasattr(membership,'member_with_proof') else metrics.member_check(membership.any_member,principal.actor,[channel]))
                if verdict==DENY:return 404,{'error':'not_found'}
                if verdict!=ALLOW:return 503,{'error':'membership_unavailable'}
                return 200,list_channel(Registry(actual_dsn,tenant,project),tenant,project,channel,before,limit)
            except psycopg.Error:return 503,{'error':'database_unavailable'}
        status,result=await run_in_threadpool(read)
        return reply(status,result)

    @app.get('/v1/tenants/{tenant}/projects/{project}/channels/{channel}/bugs/{bug}/snapshot')
    async def snapshot(request: Request, tenant: str, project: str, channel: str, bug: str):
        def reply(status,data):
            return JSONResponse(data,status_code=status,headers={'Cache-Control':'no-store'})
        if request.url.query or not all(re.fullmatch(r'[\w-]+',v) for v in (tenant,project,channel,bug)):
            return reply(404,{'error':'not_found'})
        class Headers:
            def get_all(self,name): return request.headers.getlist(name)
            def get(self,name,default=None): return request.headers.get(name,default)
        headers=Headers()
        handler=SimpleNamespace(headers=headers,command='GET',path=raw_target(request))
        def read():
            principal=authorize(verifier,handler,tenant,project)
            if isinstance(principal,Deny):
                return (404,{'error':'not_found'}) if principal.reason=='forbidden' else (503 if principal.reason in UNAVAILABLE else 401,{'error':principal.reason})
            if membership is None: return 503,{'error':'membership_unavailable'}
            actual_dsn=dsn or os.environ.get('REGISTRY_DATABASE_URL','')
            if not actual_dsn: return 503,{'error':'database_unavailable'}
            try:
                if resolve_channel(actual_dsn,channel)!=(tenant,project): return 404,{'error':'not_found'}
                verdict=(metrics.member_check(membership.member_with_proof,principal.actor,channel,headers)
                         if hasattr(membership,'member_with_proof') else metrics.member_check(membership.any_member,principal.actor,[channel]))
                if verdict==DENY: return 404,{'error':'not_found'}
                if verdict!=ALLOW: return 503,{'error':'membership_unavailable'}
                store=Registry(actual_dsn,tenant,project); canonical=str(uuid.UUID(bug))
                with store.connect() as db:
                    visible=db.execute('''SELECT 1 FROM message_bindings m WHERE m.tenant_id=%s AND m.project_id=%s
                        AND m.channel_id=%s AND status_canonical(m.tenant_id,m.project_id,m.bug_id)=
                        status_canonical(m.tenant_id,m.project_id,%s::uuid) LIMIT 1''',(tenant,project,channel,canonical)).fetchone()
                if not visible: return 404,{'error':'not_found'}
                result=read_snapshot(store,canonical,channel_id=channel)
                if not result: return 404,{'error':'not_found'}
                for axis in result['axes'].values():
                    if axis.get('needs_reconcile',False):axis['state']=None
                return 200,result
            except (ValueError,TypeError): return 400,{'error':'invalid_request'}
            except psycopg.Error: return 503,{'error':'database_unavailable'}
        status,result=await run_in_threadpool(read)
        # Legacy json.dumps(default=str) handles UUID and datetime values.
        return JSONResponse(json.loads(json.dumps(result,default=str)),status_code=status,headers={'Cache-Control':'no-store'})

    @app.api_route('/{legacy_path:path}',methods=['GET','POST'])
    async def unmatched_route(request:Request, legacy_path:str):
        if legacy_path in ('docs','redoc','openapi.json'):
            return JSONResponse({'detail':'Not Found'},status_code=404)
        return JSONResponse({'error':'not_found'},status_code=404,headers={'Cache-Control':'no-store'})

    return app


app = create_app()
