"""Scoped authenticated Archon gateway. Unknown starts require reconciliation."""
import hmac
import http.client
import json
import os
import ssl
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from api.archon_gateway import consume
from registry import Registry


def make_server(dsn, tenant, project, token, archon_host, workflow, conversation, port=0, *,
                cert, key, client_ca, archon_ca, archon_port=443, archon_client_cert=None, archon_client_key=None, archon_token=None):
    if os.environ.get('REGISTRY_GOCLAW_REVIEW_STORE') != 'production':
        raise ValueError('production review store required')
    if not all(isinstance(x, str) and x for x in (dsn, tenant, project, token, archon_host, workflow, conversation)):
        raise ValueError('all gateway configuration is required')
    if (len(token) < 32 or not token.isascii() or any(ord(c) < 33 or ord(c) == 127 for c in token)
            or any(c in archon_host for c in '/:@?#') or not 1 <= archon_port <= 65535):
        raise ValueError('invalid gateway token or Archon host')
    if not all(c.isalnum() or c in '-_' for c in workflow):
        raise ValueError('invalid workflow')
    uuid.UUID(conversation)
    inbound = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    inbound.minimum_version = ssl.TLSVersion.TLSv1_2
    inbound.load_cert_chain(cert, key)
    inbound.load_verify_locations(cafile=client_ca)
    inbound.verify_mode = ssl.CERT_REQUIRED
    outbound = ssl.create_default_context(cafile=archon_ca)
    outbound.minimum_version = ssl.TLSVersion.TLSv1_2
    if not archon_client_cert or not archon_client_key or not archon_token:
        raise ValueError('upstream mTLS and bearer token required')
    outbound.load_cert_chain(archon_client_cert, archon_client_key)
    registry = Registry(dsn, tenant, project)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_): pass
        def reply(self, code, body):
            raw = json.dumps(body, separators=(',', ':')).encode()
            self.send_response(code); self.send_header('Content-Type', 'application/json')
            self.send_header('Cache-Control', 'no-store'); self.send_header('Content-Length', str(len(raw)))
            self.end_headers(); self.wfile.write(raw)
        def do_POST(self):
            if self.path != '/v1/integrations/archon-start': return self.reply(404, {'error':'not_found'})
            auth = self.headers.get_all('Authorization') or []
            if len(auth) != 1 or not auth[0].isascii() or not hmac.compare_digest(auth[0], 'Bearer ' + token):
                return self.reply(401, {'error':'unauthorized'})
            try:
                content_types = self.headers.get_all('Content-Type') or []
                content_lengths = self.headers.get_all('Content-Length') or []
                if (len(content_types) != 1 or content_types[0].split(';')[0].strip().lower() != 'application/json'
                        or len(content_lengths) != 1 or self.headers.get_all('Transfer-Encoding')): raise ValueError()
                size = int(content_lengths[0])
                if not 0 < size <= 1024: raise ValueError()
                def unique(pairs):
                    result = {}
                    for name, value in pairs:
                        if name in result: raise ValueError('duplicate key')
                        result[name] = value
                    return result
                payload = json.loads(self.rfile.read(size), object_pairs_hook=unique)
                if not isinstance(payload, dict) or set(payload) != {'run_id', 'claim_id'}: raise ValueError()
                run, claim = (str(uuid.UUID(payload[k])) for k in ('run_id', 'claim_id'))
                if (run, claim) != (payload['run_id'], payload['claim_id']): raise ValueError()
            except (ValueError, TypeError, KeyError): return self.reply(400, {'error':'invalid_request'})
            try: solution = consume(registry, claim, run)
            except Exception: return self.reply(503, {'error':'registry_unavailable'})
            if solution is None: return self.reply(409, {'error':'not_authorized_or_consumed'})
            # The claim is consumed before I/O. A timeout is an uncertain start,
            # not permission to retry; reconcile the fixed run ID with Archon.
            try:
                conn = http.client.HTTPSConnection(archon_host, archon_port, timeout=5, context=outbound)
                body = json.dumps({'conversationId': conversation, 'message': solution, 'runId': run}).encode()
                conn.request('POST', '/api/workflows/' + workflow + '/run', body, {'Content-Type':'application/json', 'Authorization':'Bearer ' + archon_token})
                response = conn.getresponse(); response.read(65537); status = response.status; conn.close()
                if not 200 <= status < 300: raise RuntimeError('Archon rejected request')
            except Exception: return self.reply(502, {'error':'start_uncertain', 'run_id':run})
            return self.reply(202, {'status':'submitted', 'run_id':run})

    server = ThreadingHTTPServer(('0.0.0.0', port), Handler)
    server.socket = inbound.wrap_socket(server.socket, server_side=True)
    return server


if __name__ == '__main__':
    e = os.environ
    def secret(name):
        value = Path(e[name]).read_text(encoding='utf-8').strip()
        if not value or '\n' in value or '\r' in value: raise ValueError('invalid secret file')
        return value
    make_server(secret('REGISTRY_DATABASE_URL_FILE'), e['REGISTRY_TENANT_ID'], e['REGISTRY_PROJECT_ID'],
                secret('REGISTRY_ARCHON_GATEWAY_TOKEN_FILE'), e['REGISTRY_ARCHON_HOST'],
                e['REGISTRY_ARCHON_WORKFLOW'], e['REGISTRY_ARCHON_CONVERSATION'],
                int(e.get('REGISTRY_ARCHON_GATEWAY_PORT', '56310')),
                cert=e['REGISTRY_GATEWAY_TLS_CERT_FILE'], key=e['REGISTRY_GATEWAY_TLS_KEY_FILE'],
                client_ca=e['REGISTRY_GATEWAY_CLIENT_CA_FILE'], archon_ca=e['REGISTRY_ARCHON_CA_FILE'], archon_client_cert=e['REGISTRY_ARCHON_CLIENT_CERT_FILE'],
                archon_client_key=e['REGISTRY_ARCHON_CLIENT_KEY_FILE'], archon_token=secret('REGISTRY_ARCHON_TOKEN_FILE'),
                archon_port=int(e.get('REGISTRY_ARCHON_PORT', '443'))).serve_forever()
