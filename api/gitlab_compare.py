"""Ancestry check against the GitLab API, for the deployment linkage.

`GitLabCompare(...)(ancestor, descendant)` answers whether `descendant` contains `ancestor`, or raises
`CompareUnavailable` when it cannot answer. It never guesses: a timeout, a refused connection, an HTTP
error, a malformed body, an unknown commit or an abbreviated SHA all raise, so the registry keeps the row
unknown instead of deciding from a missing fact.

GitLab answers with `GET /api/v4/projects/:id/repository/merge_base?refs[]=A&refs[]=B`: `A` is an ancestor
of `B` exactly when their merge base is `A`. Answers are immutable git facts, so they are kept in a bounded
in-process memo. Concurrent callers that need the same missing fact wait on one in-flight request (single
flight), and a semaphore caps concurrent requests to GitLab. Socket operations and semaphore waits have timeouts; response streaming has no total deadline.

The access token is read from the environment variable named by `token_env` when a request is made; it is
sent only in the `PRIVATE-TOKEN` header and never logged or put in an exception message.
"""
import json
import os
import re
import threading
import urllib.error
import urllib.parse
import urllib.request
from collections import OrderedDict

SHA = re.compile(r'[0-9a-f]{40}')


class CompareUnavailable(Exception):
    """The ancestry source did not give an answer."""


def from_env(env=None):
    """(compare, check_method) from REGISTRY_GITLAB_URL and REGISTRY_GITLAB_PROJECT_ID, or (None, '') when
    neither is set. Setting only one of them is a configuration error."""
    env = os.environ if env is None else env
    url, project = env.get('REGISTRY_GITLAB_URL', '').strip(), env.get('REGISTRY_GITLAB_PROJECT_ID', '').strip()
    if not url and not project:
        return None, ''
    if not (url and project):
        raise ValueError('set both REGISTRY_GITLAB_URL and REGISTRY_GITLAB_PROJECT_ID, or neither')
    return GitLabCompare(url, project), 'gitlab_merge_base'


class RefuseRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise CompareUnavailable('GitLab redirect refused')


class GitLabCompare:
    def __init__(self, base_url, gitlab_project_id, token_env='REGISTRY_GITLAB_TOKEN', timeout=10.0,
                 max_concurrent=4, memo_size=10000, opener=None):
        parsed = urllib.parse.urlsplit(base_url)
        if parsed.scheme not in ('http', 'https') or not parsed.hostname or parsed.query or parsed.fragment or parsed.username:
            raise ValueError('invalid GitLab base URL')
        if parsed.scheme == 'http' and parsed.hostname not in ('127.0.0.1', 'localhost', '::1'):
            raise ValueError('plain http is allowed only for a loopback GitLab stub')
        if not str(gitlab_project_id).strip() or timeout <= 0 or max_concurrent < 1 or memo_size < 1:
            raise ValueError('invalid compare settings')
        self.base = base_url.rstrip('/')
        self.project = urllib.parse.quote(str(gitlab_project_id), safe='')
        self.token_env, self.timeout, self.memo_size = token_env, float(timeout), memo_size
        self.max_concurrent = max_concurrent
        self.slots = threading.BoundedSemaphore(max_concurrent)
        self.opener = opener or urllib.request.build_opener(urllib.request.ProxyHandler({}), RefuseRedirect())
        self.memo = OrderedDict()
        self.inflight = {}
        self.lock = threading.Lock()
        self.projects = {str(gitlab_project_id): self}
        self.project_lock = threading.Lock()
        self.stats = {'requests': 0, 'memo_hits': 0, 'shared_waits': 0, 'unavailable': 0}

    def __call__(self, ancestor, descendant):
        if not (isinstance(ancestor, str) and isinstance(descendant, str) and SHA.fullmatch(ancestor) and SHA.fullmatch(descendant)):
            raise CompareUnavailable('full lowercase commit SHAs required')
        if ancestor == descendant:
            return True
        key = (ancestor, descendant)
        with self.lock:
            if key in self.memo:
                self.memo.move_to_end(key)
                self.stats['memo_hits'] += 1
                return self.memo[key]
            flight = self.inflight.get(key)
            leader = flight is None
            if leader:
                flight = self.inflight[key] = {'done': threading.Event(), 'answer': None}
            else:
                self.stats['shared_waits'] += 1
        if not leader:
            # Bound the follower wait; socket streaming can outlast it.
            if not flight['done'].wait(self.timeout + 1) or flight['answer'] is None:
                raise CompareUnavailable('shared compare did not answer')
            return flight['answer']
        answer = None
        try:
            answer = self._ask(ancestor, descendant)
            with self.lock:
                self.memo[key] = answer
                while len(self.memo) > self.memo_size:
                    self.memo.popitem(last=False)
            return answer
        finally:
            with self.lock:
                flight['answer'] = answer
                self.inflight.pop(key, None)
            flight['done'].set()

    def _ask(self, ancestor, descendant):
        token = os.environ.get(self.token_env, '')
        if not token:
            self._count('unavailable')
            raise CompareUnavailable('GitLab token not configured')
        query = urllib.parse.urlencode([('refs[]', ancestor), ('refs[]', descendant)])
        request = urllib.request.Request('%s/api/v4/projects/%s/repository/merge_base?%s' % (self.base, self.project, query),
                                         headers={'PRIVATE-TOKEN': token, 'Accept': 'application/json'})
        if not self.slots.acquire(timeout=self.timeout):
            self._count('unavailable')
            raise CompareUnavailable('compare concurrency cap reached')
        try:
            self._count('requests')
            with self.opener.open(request, timeout=self.timeout) as response:
                if response.status != 200:
                    raise CompareUnavailable('unexpected GitLab status')
                body = json.loads(response.read(65536))
        except CompareUnavailable:
            self._count('unavailable')
            raise
        except (urllib.error.URLError, OSError, ValueError) as exc:
            # The exception text may carry the URL; only the type is kept.
            self._count('unavailable')
            raise CompareUnavailable('GitLab compare failed: %s' % type(exc).__name__) from None
        finally:
            self.slots.release()
        base = body.get('id') if isinstance(body, dict) else None
        if not isinstance(base, str) or not SHA.fullmatch(base):
            self._count('unavailable')
            raise CompareUnavailable('malformed merge base')
        return base == ancestor

    def _count(self, name):
        with self.lock:
            self.stats[name] += 1

    def for_project(self, gitlab_project_id):
        """Reuse a per-project memo and a semaphore shared across all projects."""
        project = str(gitlab_project_id)
        with self.project_lock:
            if project not in self.projects:
                child = GitLabCompare(self.base, project, self.token_env, self.timeout,
                                      self.max_concurrent, self.memo_size, self.opener)
                child.slots = self.slots
                child.lock = self.lock
                child.stats = self.stats
                child.projects = self.projects
                child.project_lock = self.project_lock
                self.projects[project] = child
            return self.projects[project]

    def metrics(self):
        with self.lock:
            stats = dict(self.stats)
        return ''.join('# TYPE registry_gitlab_compare_%s_total counter\nregistry_gitlab_compare_%s_total %d\n' % (k, k, v) for k, v in stats.items())
