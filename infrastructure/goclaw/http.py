"""HTTPS GoClaw client. Scope is fixed by its operator-provisioned webhook token.

The async response does not identify an agent. Token/agent binding and a
read-only agent tool policy must be established out-of-band before enabling.
"""
import json,queue,ssl,threading,urllib.request,uuid
from urllib.parse import urlsplit

_SLOTS=threading.BoundedSemaphore(4)
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None

class GoClawHTTP:
    def __init__(self,origin,token,*,ca_file=None,timeout=3):
        p=urlsplit(origin)
        if (p.scheme!='https' or not p.hostname or p.username or p.password or p.path not in ('','/')
            or p.query or p.fragment or any(c.isspace() for c in origin)
            or not isinstance(token,str) or not token or '\r' in token or '\n' in token
            or not isinstance(timeout,(int,float)) or isinstance(timeout,bool) or not 0<timeout<=5):
            raise ValueError('HTTPS origin, token and bounded timeout required')
        self.origin,self.token,self.timeout=origin.rstrip('/'),token,timeout
        self.opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),_NoRedirect(),
                         urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=ca_file or None)))
    def start(self,key,body):
        if not isinstance(key,str) or str(uuid.UUID(key))!=key or not isinstance(body,bytes) or not 0<len(body)<=65536:
            raise ValueError('canonical key and bounded request required')
        if not _SLOTS.acquire(blocking=False):raise TimeoutError('GoClaw capacity reached')
        result=queue.Queue(maxsize=1)
        def send():
            try:
                req=urllib.request.Request(self.origin+'/v1/webhooks/llm',data=body,method='POST',headers={
                    'Content-Type':'application/json','Authorization':'Bearer '+self.token,'Idempotency-Key':key})
                with self.opener.open(req,timeout=self.timeout) as response:
                    if response.status!=202:raise ValueError('unexpected response status')
                    raw=response.read(65537)
                if len(raw)>65536:raise ValueError('response too large')
                data=json.loads(raw)
                if not isinstance(data,dict) or data.get('status')!='queued' or str(uuid.UUID(data['call_id']))!=data['call_id']:
                    raise ValueError('invalid GoClaw response')
                result.put((True,data))
            except Exception as exc:result.put((False,exc))
            finally:_SLOTS.release()
        try:threading.Thread(target=send,daemon=True).start()
        except Exception:_SLOTS.release();raise
        try:ok,value=result.get(timeout=self.timeout)
        except queue.Empty:raise TimeoutError('GoClaw request deadline') from None
        if not ok:raise value
        return value
