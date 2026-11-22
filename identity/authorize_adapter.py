"""Adapt signed identity to the registry's server-owned resource mapping."""

import security

try:
    from .verifier import Deny
except ImportError:
    from verifier import Deny


class AuthorizeAdapter:
    def __init__(self, verifier, resolve_resource):
        self.verifier = verifier
        self.resolve_resource = resolve_resource

    def verify(self, request):
        try:
            tenant, project, channel = self.resolve_resource(request)
            if not all(isinstance(v, str) and v for v in (tenant, project, channel)):
                return security.Deny('resource_unavailable')
            identity = self.verifier.verify(request)
            if isinstance(identity, Deny):
                if identity.delta is not None:
                    return security.Deny(identity.reason, delta_s=identity.delta)
                return security.Deny(identity.reason)
            if identity.channel != channel:
                return security.Deny('resource_unavailable')
            return security.Principal(tenant, project, identity.pubkey)
        except Exception:
            return security.Deny('resource_unavailable')
