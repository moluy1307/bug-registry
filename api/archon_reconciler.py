"""Read-only Archon run lookup through an authenticated HTTPS gateway.

The gateway must authenticate the bearer token and establish the Archon user;
this module never sends or trusts the Archon reverse-proxy identity header.
"""
import json
import queue
import threading
import urllib.request
import uuid
from urllib.parse import urlsplit
from adapter_archon import DispatchUnanswered


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs): return None


class ScopedRunStore:
    def __init__(self, registry): self.registry=registry
    def run_id_for_dispatch(self, key):
        with self.registry.connect() as db:
            row=db.execute('SELECT run_id FROM archon_runs WHERE tenant_id=%s AND project_id=%s AND dispatch_key=%s',
                (self.registry.tenant_id,self.registry.project_id,key)).fetchone()
        return row['run_id'] if row else None


class ArchonReader:
    def __init__(self, origin, token, store, timeout=3):
        p=urlsplit(origin)
        if (p.scheme!='https' or not p.hostname or p.username or p.password or p.path not in ('','/')
                or p.query or p.fragment or any(c.isspace() for c in origin)):
            raise ValueError('Archon HTTPS origin required')
        if not isinstance(token,str) or not token or '\r' in token or '\n' in token or not 0 < timeout <= 5:
            raise ValueError('Archon gateway token and bounded timeout required')
        self.origin,self.token,self.store,self.timeout=origin.rstrip('/'),token,store,timeout
        self.opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),_NoRedirect())
        self.slots=threading.BoundedSemaphore(4)

    def _get(self, ident):
        req=urllib.request.Request(self.origin+'/api/workflows/runs/'+ident,
                                   headers={'Authorization':'Bearer '+self.token,'Accept':'application/json'})
        with self.opener.open(req,timeout=self.timeout) as response:
            raw=response.read(1024*1024+1)
        if len(raw)>1024*1024: raise ValueError('response too large')
        return json.loads(raw)

    def find(self, key):
        try:
            ident=self.store.run_id_for_dispatch(key)
            if not isinstance(ident,str) or str(uuid.UUID(ident)) != ident: raise ValueError('run identity unavailable')
            if not self.slots.acquire(blocking=False): raise TimeoutError('Archon lookup capacity reached')
            result_queue=queue.Queue(maxsize=1)
            def request():
                try: result_queue.put((True,self._get(ident)))
                except Exception as exc: result_queue.put((False,exc))
                finally: self.slots.release()
            try: threading.Thread(target=request,daemon=True).start()
            except Exception:
                self.slots.release()
                raise
            try: ok,result=result_queue.get(timeout=self.timeout)
            except queue.Empty: raise TimeoutError('Archon lookup deadline') from None
            if not ok: raise result
            run=result.get('run') or {}
            state={'pending':'queued','running':'running','completed':'done','failed':'failed'}.get(run.get('status'))
            if run.get('id') != ident or state is None: raise ValueError('run state unavailable')
            return {'run_id':ident,'status':state,'failure_kind':'error' if state=='failed' else None}
        except Exception as exc:
            # In particular, 404 is uncertain: Archon creates runs asynchronously.
            raise DispatchUnanswered('Archon run cannot be verified') from exc
