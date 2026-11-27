"""Optional dispatcher caller. One input, one claim/authorize/start; never retries.

This is a standalone integration artifact, not an installed n8n workflow.
The caller must retain the returned run ID and reconcile any unknown outcome.
"""
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import ssl
import sys
import time
import urllib.error
import urllib.request
import uuid
from urllib.parse import urlsplit


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs): return None


def config_secret(name):
    value = Path(os.environ[name]).read_text(encoding='utf-8').strip()
    if not value or '\r' in value or '\n' in value: raise ValueError('invalid secret file')
    return value


def origin(name):
    value = os.environ[name]; parsed = urlsplit(value)
    if (parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.password or
            parsed.path not in ('', '/') or parsed.query or parsed.fragment):
        raise ValueError('HTTPS origin required')
    return value.rstrip('/')


def submit(opener, url, body, headers):
    req = urllib.request.Request(url, data=body, method='POST', headers=headers)
    with opener.open(req, timeout=8) as response:
        raw = response.read(65537)
        if len(raw) > 65536: raise ValueError('response too large')
        return response.status, json.loads(raw)


def run(event):
    if not isinstance(event, dict) or set(event) != {'project_id', 'issue_iid', 'run_id'}:
        raise ValueError('invalid input')
    project, issue, run_id = (str(event[k]) for k in ('project_id', 'issue_iid', 'run_id'))
    if not all(re.fullmatch(r'[1-9][0-9]{0,9}', x) and int(x) <= 2147483647 for x in (project, issue)):
        raise ValueError('invalid issue identity')
    if str(uuid.UUID(run_id)) != run_id: raise ValueError('invalid run identity')
    registry, gateway = origin('REGISTRY_ORIGIN'), origin('ARCHON_GATEWAY_ORIGIN')
    claim_secret, token = config_secret('REGISTRY_CLAIM_SECRET_FILE'), config_secret('ARCHON_GATEWAY_TOKEN_FILE')
    registry_tls = ssl.create_default_context(cafile=os.environ['REGISTRY_CA_FILE'])
    gateway_tls = ssl.create_default_context(cafile=os.environ['ARCHON_GATEWAY_CA_FILE'])
    gateway_tls.load_cert_chain(os.environ['ARCHON_GATEWAY_CLIENT_CERT_FILE'], os.environ['ARCHON_GATEWAY_CLIENT_KEY_FILE'])
    reg = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(), urllib.request.HTTPSHandler(context=registry_tls))
    gw = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(), urllib.request.HTTPSHandler(context=gateway_tls))

    def signed(path, value):
        body = json.dumps(value, separators=(',', ':')).encode(); stamp = str(int(time.time()))
        digest = hmac.new(claim_secret.encode(), stamp.encode()+b'.'+body, hashlib.sha256).hexdigest()
        return submit(reg, registry+path, body, {'Content-Type':'application/json','X-Timestamp':stamp,'X-Signature':digest})

    result = {'run_id':run_id, 'action':'unknown', 'reason':'claim_uncertain'}
    try:
        status, claim = signed('/v1/integrations/issue-dispatch-claim',
                               {'project_id':project,'issue_iid':issue,'delivery_id':run_id})
        if status != 200 or claim.get('action') not in ('start','hold','unknown'): return result
        if claim['action'] != 'start': return {'run_id':run_id,'action':claim['action'],'reason':claim.get('reason','')}
        claim_id = claim.get('claim_id');
        if str(uuid.UUID(claim_id)) != claim_id: return result
    except Exception: return result
    result = {'run_id':run_id,'claim_id':claim_id,'action':'unknown','reason':'authorization_uncertain'}
    try:
        status, auth = signed('/v1/integrations/issue-dispatch-authorize', {'claim_id':claim_id,'delivery_id':run_id})
        if status != 200 or auth.get('action') not in ('start','hold','unknown'): return result
        if auth['action'] != 'start': return {**result,'action':auth['action'],'reason':auth.get('reason','')}
    except Exception: return result
    result['reason'] = 'gateway_start_uncertain'
    try:
        body = json.dumps({'claim_id':claim_id,'run_id':run_id},separators=(',', ':')).encode()
        status, started = submit(gw, gateway+'/v1/integrations/archon-start', body,
                                 {'Content-Type':'application/json','Authorization':'Bearer '+token})
        if status == 202 and started == {'status':'submitted','run_id':run_id}:
            return {**result,'action':'submitted','reason':''}
    except Exception: pass
    return result


if __name__ == '__main__':
    try:
        raw = sys.stdin.buffer.read(4097)
        if len(raw) > 4096: raise ValueError('input too large')
        output = run(json.loads(raw))
    except (ValueError, TypeError, KeyError, OSError):
        output = {'action':'unknown','reason':'invalid_input_or_configuration'}
    print(json.dumps(output, separators=(',', ':')))
