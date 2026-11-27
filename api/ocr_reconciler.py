"""Opt-in read-only GitLab OCR evidence client used by the scoped jobs worker.

Uses one pinned GitLab origin, numeric project and OCR author. The consumer must
not call a completed review a verified fix. API failures erase the cached result.
"""
import json
import re
import queue
import threading
import time
import urllib.request
from urllib.parse import urlsplit
from api.ocr_status_proof import select_review_status

MAX_BYTES = 2 * 1024 * 1024
MAX_PAGES = 20

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): return None

class OCRReconciler:
    def __init__(self, origin, token, project_id, author_id, *, enabled=False,
                 fresh_for=60, timeout=2, overall_timeout=5, clock=time.time):
        parsed = urlsplit(origin)
        if (not parsed.hostname or parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment
                or (parsed.scheme != 'https' and not (parsed.scheme == 'http' and parsed.hostname in ('127.0.0.1','localhost','::1')))):
            raise ValueError('invalid GitLab origin')
        if (not isinstance(token,str) or not token or '\r' in token or '\n' in token
                or type(project_id) is not int or project_id <= 0 or type(author_id) is not int or author_id <= 0
                or not 0 < timeout <= 5 or not 0 < overall_timeout <= 10 or not 0 < fresh_for <= 300):
            raise ValueError('invalid GitLab OCR settings')
        self.origin,self.token,self.project_id,self.author_id = origin,token,project_id,author_id
        self.enabled,self.fresh_for,self.timeout,self.clock = enabled,fresh_for,timeout,clock
        self.overall_timeout = overall_timeout
        self._results = {}; self._lock = threading.RLock(); self._generation = {}
        self._slots = threading.BoundedSemaphore(4)
        # Do not route this credential through an ambient HTTP(S)_PROXY.
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())

    def _get(self,path):
        request = urllib.request.Request(self.origin + '/api/v4' + path,headers={'PRIVATE-TOKEN':self.token})
        with self._opener.open(request,timeout=self.timeout) as response:
            raw = response.read(MAX_BYTES+1)
            if len(raw) > MAX_BYTES: raise ValueError('GitLab response too large')
            return json.loads(raw),response.headers.get('X-Next-Page')

    def _fetch(self,mr_iid):
            try:
                prefix='/projects/%d' % self.project_id
                mr_path=prefix+'/merge_requests/%d' % mr_iid
                mr,_=self._get(mr_path)
                head=mr.get('sha') if isinstance(mr,dict) else None
                if not isinstance(head,str) or not re.fullmatch(r'[0-9a-f]{40}',head): return {'state':'unknown'}
                rows=[]; page=1
                for _ in range(MAX_PAGES):
                    page_rows,next_page=self._get(prefix+'/repository/commits/'+head+'/statuses?name=ocr-review&per_page=100&page='+str(page))
                    if not isinstance(page_rows,list): return {'state':'unknown'}
                    rows.extend(page_rows)
                    if next_page == '': break
                    if next_page is None or not next_page.isdigit() or int(next_page) != page+1: return {'state':'unknown'}
                    page += 1
                else: return {'state':'unknown'}
                latest,_=self._get(mr_path)
                if not isinstance(latest,dict) or latest.get('sha') != head: return {'state':'unknown'}
                result=select_review_status(rows,head,self.author_id)
                return dict(result)
            except Exception:
                return {'state':'unknown'}

    def reconcile(self,mr_iid):
        if type(mr_iid) is not int or mr_iid <= 0: return {'state':'unknown'}
        with self._lock:
            self._results.pop(mr_iid,None)
            generation=self._generation.get(mr_iid,0)+1
            self._generation[mr_iid]=generation
            if not self.enabled or not self._slots.acquire(blocking=False): return {'state':'unknown'}
        output=queue.Queue(maxsize=1)
        def run():
            try: output.put(self._fetch(mr_iid))
            finally: self._slots.release()
        threading.Thread(target=run,daemon=True).start()
        try: result=output.get(timeout=self.overall_timeout)
        except queue.Empty: return {'state':'unknown'}
        with self._lock:
            if not self.enabled or self._generation.get(mr_iid) != generation: return {'state':'unknown'}
            if result['state'] != 'unknown':
                result=dict(result,checked_at=self.clock(),mr_iid=mr_iid,project_id=self.project_id)
                self._results[mr_iid]=result
            return dict(result)

    def current(self,mr_iid):
        with self._lock:
            result=self._results.get(mr_iid)
            if not self.enabled or not result or self.clock()-result['checked_at'] > self.fresh_for or self.clock()<result['checked_at']:
                self._results.pop(mr_iid,None)
                return {'state':'unknown'}
            return dict(result)
