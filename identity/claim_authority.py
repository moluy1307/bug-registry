"""Explicit scoped operators for manually releasing verified failed claims."""
import re
from membership import ALLOW,DENY

class ClaimAuthority:
    def __init__(self,tenant,project,actors):
        if not all(isinstance(x,str) and x.strip() for x in (tenant,project)):
            raise ValueError('claim authority scope required')
        if not actors or any(not re.fullmatch(r'[0-9a-f]{64}',a) for a in actors):
            raise ValueError('claim authority requires explicit Buzz public keys')
        self.tenant,self.project,self.actors=tenant,project,frozenset(actors)
    def can_release_claim(self,actor,tenant,project):
        return ALLOW if (tenant,project)==(self.tenant,self.project) and actor in self.actors else DENY

def from_env(env):
    mode=env.get('REGISTRY_OPERATOR_CLAIM_RELEASE','disabled')
    if mode=='disabled':return None
    if mode!='enabled':raise ValueError('invalid claim release mode')
    return ClaimAuthority(env.get('REGISTRY_TENANT_ID',''),env.get('REGISTRY_PROJECT_ID',''),
                          [x.strip() for x in env.get('REGISTRY_CLAIM_RELEASE_ACTORS','').split(',') if x.strip()])
