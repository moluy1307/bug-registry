"""Fail-closed verifier boundary and webhook message authentication."""
from dataclasses import dataclass
import hashlib
import hmac
import time

@dataclass(frozen=True)
class Principal:
    tenant_id: str
    project_id: str
    actor: str

@dataclass(frozen=True)
class Deny:
    reason: str
    delta_s: float | None = None

def authorize(verifier, request, tenant_id, project_id):
    if verifier is None:
        return Deny('verifier_unavailable')
    try:
        principal = verifier.verify(request)
    except Exception:
        return Deny('verifier_unavailable')
    if not isinstance(principal, Principal):
        return principal if isinstance(principal, Deny) else Deny('verifier_invalid')
    if (principal.tenant_id, principal.project_id) != (tenant_id, project_id):
        return Deny('forbidden')
    return principal

def authenticate_webhook(secret, timestamp, body, signature, now=None, window=300):
    if not secret or not isinstance(body, bytes) or not isinstance(signature, str):
        return False
    try:
        stamp = int(timestamp)
        if abs((time.time() if now is None else now) - stamp) > window:
            return False
        expected = hmac.new(secret.encode(), str(timestamp).encode() + b'.' + body, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, signature)
    except (ValueError, TypeError):
        return False

