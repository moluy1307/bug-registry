"""Bounded, project-pinned GitLab read-back for authenticated native hooks."""
import json
import queue
import ssl
import threading
import time
import urllib.request
from urllib.parse import urlsplit

_SLOTS=threading.BoundedSemaphore(4)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs): return None


class GitLabReadback:
    def __init__(self, origin, token, project, timeout=3, *, ca_file=None):
        p=urlsplit(origin)
        if (p.scheme!='https' or not p.hostname or p.username or p.password or p.path not in ('','/')
                or p.query or p.fragment or any(c.isspace() for c in origin)):
            raise ValueError('GitLab HTTPS origin required')
        if not isinstance(token,str) or not token or '\r' in token or '\n' in token or not str(project).isdecimal() or not 0 < timeout <= 5:
            raise ValueError('GitLab token and numeric project required')
        self.origin,self.token,self.project,self.timeout=origin.rstrip('/'),token,str(project),timeout
        self.opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),_NoRedirect(),
            urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=ca_file or None)))

    def _get(self, path, timeout):
        request=urllib.request.Request(self.origin+'/api/v4'+path,headers={'PRIVATE-TOKEN':self.token,'Accept':'application/json'})
        if not _SLOTS.acquire(blocking=False): raise TimeoutError('GitLab read-back capacity reached')
        result_queue=queue.Queue(maxsize=1)
        def fetch():
            try:
                with self.opener.open(request,timeout=timeout) as response:
                    result_queue.put((True,(response.read(1024*1024+1),response.headers.get('X-Next-Page',''))))
            except Exception as exc: result_queue.put((False,exc))
            finally: _SLOTS.release()
        try: threading.Thread(target=fetch,daemon=True).start()
        except Exception:
            _SLOTS.release()
            raise
        try: ok,result=result_queue.get(timeout=timeout)
        except queue.Empty: raise TimeoutError('GitLab read-back deadline') from None
        if not ok: raise result
        raw,next_page=result
        if len(raw)>1024*1024: raise ValueError('GitLab response too large')
        return json.loads(raw),next_page

    def _path(self, project, mr):
        if str(project)!=self.project or not str(mr).isdecimal() or int(mr)<1: raise ValueError('project or MR mismatch')
        return '/projects/'+self.project+'/merge_requests/'+str(mr)

    def merge_request(self, project, mr):
        result,_=self._get(self._path(project,mr),self.timeout)
        if (not isinstance(result,dict) or str(result.get('iid'))!=str(mr)
                or str(result.get('project_id'))!=self.project or result.get('state')!='merged'):
            raise ValueError('GitLab response identity mismatch')
        return result

    def issue(self, project, iid):
        if str(project)!=self.project or not str(iid).isascii() or not str(iid).isdecimal() or int(iid)<1:
            raise ValueError('project or issue mismatch')
        result,_=self._get('/projects/'+self.project+'/issues/'+str(iid),self.timeout)
        if (not isinstance(result,dict) or str(result.get('iid'))!=str(iid)
                or str(result.get('project_id'))!=self.project or result.get('state') not in ('opened','closed')):
            raise ValueError('GitLab issue identity or state mismatch')
        return result

    def merge_request_commits(self, project, mr):
        path=self._path(project,mr); deadline=time.monotonic()+10; commits=[]
        for page in range(1,6):
            remaining=deadline-time.monotonic()
            if remaining<=0: raise TimeoutError('GitLab read-back deadline')
            rows,nxt=self._get(path+'/commits?per_page=100&page='+str(page),min(self.timeout,remaining))
            if not isinstance(rows,list): raise ValueError('invalid GitLab commits')
            commits.extend(rows)
            if not nxt: return commits
            if nxt != str(page+1): raise ValueError('invalid GitLab pagination')
        raise ValueError('GitLab commit page limit')
