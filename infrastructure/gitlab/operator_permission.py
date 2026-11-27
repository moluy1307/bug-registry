"""Server-configured per-operator GitLab permission checks for issue linking.

Actor mapping and token file paths come from trusted operator configuration.
Each request verifies both the token owner and current project permission.
"""
import json
import queue
import re
import ssl
import threading
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit
from membership import ALLOW, DENY, UNAVAILABLE
from infrastructure.gitlab.readback import GitLabReadback

_SLOTS = threading.BoundedSemaphore(4)
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs): return None

class GitLabOperatorPermission:
    def __init__(self, origin, project, identities, *, ca_file=None, timeout=2):
        p=urlsplit(origin)
        if (p.scheme!='https' or not p.hostname or p.username or p.password or p.path not in ('','/')
                or p.query or p.fragment or any(c.isspace() for c in origin)):
            raise ValueError('GitLab HTTPS origin required')
        if not re.fullmatch(r'[1-9][0-9]*',str(project)) or not 0<timeout<=3:
            raise ValueError('GitLab project and bounded timeout required')
        if not isinstance(identities,dict) or not identities: raise ValueError('operator mapping required')
        for actor,entry in identities.items():
            if (not re.fullmatch(r'[0-9a-f]{64}',actor) or not isinstance(entry,dict)
                or set(entry)!={'user_id','token_file'} or type(entry['user_id']) is not int or entry['user_id']<1
                or not isinstance(entry['token_file'],str) or not Path(entry['token_file']).is_absolute()):
                raise ValueError('invalid operator mapping')
        self.origin=origin.rstrip('/'); self.project=str(project); self.identities=dict(identities); self.timeout=timeout
        self.opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),_NoRedirect(),
            urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=ca_file or None)))

    def _get(self,path,token):
        request=urllib.request.Request(self.origin+'/api/v4'+path,headers={'PRIVATE-TOKEN':token,'Accept':'application/json'})
        with self.opener.open(request,timeout=self.timeout) as response: raw=response.read(65537)
        if len(raw)>65536:raise ValueError('response too large')
        value=json.loads(raw)
        if not isinstance(value,dict):raise ValueError('invalid response')
        return value

    def _check(self,actor):
        entry=self.identities[actor]
        token=Path(entry['token_file']).read_text(encoding='utf-8').strip()
        if not token or '\r' in token or '\n' in token:return UNAVAILABLE
        user=self._get('/user',token)
        if type(user.get('id')) is not int:return UNAVAILABLE
        if user['id']!=entry['user_id']:return DENY
        project=self._get('/projects/'+self.project,token)
        if type(project.get('id')) is not int or str(project['id'])!=self.project:return UNAVAILABLE
        issues=project.get('issues_access_level')
        if issues=='disabled':return DENY
        if issues not in ('enabled','private'):return UNAVAILABLE
        permissions=project.get('permissions')
        access=permissions.get('project_access') if isinstance(permissions,dict) else None
        access=access.get('access_level') if isinstance(access,dict) else None
        return (ALLOW if access>=30 else DENY) if type(access) is int else UNAVAILABLE

    def can_create_issue(self,actor,gitlab_project):
        if actor not in self.identities or str(gitlab_project)!=self.project:return DENY
        if not _SLOTS.acquire(blocking=False):return UNAVAILABLE
        output=queue.Queue(maxsize=1)
        def check():
            try:output.put(self._check(actor))
            except Exception:output.put(UNAVAILABLE)
            finally:_SLOTS.release()
        try:threading.Thread(target=check,daemon=True).start()
        except Exception:_SLOTS.release();return UNAVAILABLE
        try:return output.get(timeout=self.timeout)
        except queue.Empty:return UNAVAILABLE

def from_env(env):
    mode=env.get('REGISTRY_OPERATOR_ISSUE_LINK','disabled')
    if mode=='disabled':return None,None
    if mode!='enabled':raise ValueError('invalid issue link mode')
    origin=env.get('REGISTRY_OPERATOR_GITLAB_ORIGIN','')
    project=env.get('REGISTRY_OPERATOR_GITLAB_PROJECT','')
    path=Path(env.get('REGISTRY_OPERATOR_GITLAB_ACTORS_FILE',''))
    if not path.is_absolute():raise ValueError('absolute operator mapping file required')
    raw=path.read_bytes()
    if len(raw)>65536:raise ValueError('operator mapping too large')
    identities=json.loads(raw)
    token_path=Path(env.get('REGISTRY_OPERATOR_GITLAB_READ_TOKEN_FILE',''))
    if not token_path.is_absolute():raise ValueError('absolute read token file required')
    token=token_path.read_text(encoding='utf-8').strip()
    permission=GitLabOperatorPermission(origin,project,identities,ca_file=env.get('REGISTRY_OPERATOR_GITLAB_CA') or None)
    return permission,GitLabReadback(origin,token,project,ca_file=env.get('REGISTRY_OPERATOR_GITLAB_CA') or None)
