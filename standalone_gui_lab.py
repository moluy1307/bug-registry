"""Read-only standalone GUI for a single configured Registry project.

Plain HTTP is restricted to loopback. Network listeners require TLS and a pinned
Host header; access is a shared, project-scoped viewer credential, not SSO.
"""
import base64
import hmac
import json
import mimetypes
import os
from pathlib import Path
import re
import ssl
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from registry import Registry
from status_message.snapshot import read_snapshot

DIST = Path(__file__).resolve().parent / 'gui' / 'dist'


def make_server(dsn, tenant, project, username, password, port=0, *, host='127.0.0.1', cert=None, key=None, public_host=None, operator=None, local_anonymous=False):
    if not all(isinstance(x, str) and x for x in (dsn, tenant, project)):
        raise ValueError('database and fixed project scope are required')
    if type(local_anonymous) is not bool or (local_anonymous and (host!='127.0.0.1' or cert or key or public_host or operator)):
        raise ValueError('anonymous viewer requires loopback-only HTTP and no operator')
    if not local_anonymous and (not isinstance(username,str) or not isinstance(password,str) or not username or ':' in username or len(password) < 16 or any(ord(c) < 32 for c in username + password)):
        raise ValueError('invalid lab credentials')
    if host != '127.0.0.1' and (not cert or not key or not public_host):
        raise ValueError('network listener requires TLS certificate, key and pinned public host')
    if bool(cert) != bool(key): raise ValueError('both TLS certificate and key are required')
    if public_host and not re.fullmatch(r'[A-Za-z0-9.-]+(?::[0-9]{1,5})?', public_host):
        raise ValueError('invalid public host')
    try:
        channel_names=json.loads(os.environ.get('REGISTRY_GUI_CHANNEL_NAMES','') or '{}')
        if (not isinstance(channel_names,dict) or len(channel_names)>500 or any(
            not isinstance(k,str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,200}',k)
            or not isinstance(v,str) or not v.strip() or len(v)>100 or not v.isprintable()
            for k,v in channel_names.items())): raise ValueError()
    except (ValueError,TypeError):raise ValueError('invalid server channel names') from None
    expected = b'' if local_anonymous else ('Basic ' + base64.b64encode((username + ':' + password).encode()).decode()).encode()
    if operator is not None:
        if os.environ.get('REGISTRY_GOCLAW_REVIEW_STORE','lab') not in ('lab','production'):
            raise ValueError('invalid GoClaw review store')
        if (not isinstance(operator,tuple) or len(operator)!=2 or not all(isinstance(x,str) and x for x in operator)
                or ':' in operator[0] or operator[0]==username or len(operator[1])<16
                or any(ord(c)<32 for c in ''.join(operator))):
            raise ValueError('separate operator credentials required')
        operator_auth = ('Basic ' + base64.b64encode((operator[0]+':'+operator[1]).encode()).decode()).encode()
    else: operator_auth = None
    from api.standalone_auth import StandaloneAuth
    auth = StandaloneAuth(expected,operator_auth,public_host,local_anonymous)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def reply(self, status, body, kind='application/json; charset=utf-8', extra=()):
            if not isinstance(body, bytes):
                body = json.dumps(body, ensure_ascii=False, default=str).encode()
            self.send_response(status)
            self.send_header('Content-Type', kind)
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('Content-Security-Policy', "default-src 'self'; connect-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'")
            self.send_header('Referrer-Policy', 'no-referrer')
            for k, v in extra: self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def authenticate(self):
            if len(self.headers.get_all('Host') or []) != 1 or len(self.headers.get_all('Authorization') or []) > 1:
                self.reply(400, {'error':'invalid_request'})
                return False
            status, error, self.is_operator = auth.authenticate(self.client_address[0], self.headers.get('Host',''),
                self.headers.get('Authorization',''), self.server.server_port)
            if status != 200:
                extra=[('WWW-Authenticate', 'Basic realm="Registry lab", charset="UTF-8"')] if status==401 else []
                self.reply(status, {'error':error}, extra=extra)
                return False
            return True

        def do_GET(self):
            if self.authenticate() is not True: return
            target = urlsplit(self.path)
            if target.path == '/':
                # Registry's standard Buzz link targets the origin root. Keep
                # its query intact while selecting this lab-only GUI mode.
                location = '/standalone' + ('?' + target.query if target.query else '')
                return self.reply(302, b'', extra=[('Location', location)])
            if target.path == '/standalone/api/overview' and not target.query:
                try:
                    from api.standalone_queries import overview
                    return self.reply(200,overview(dsn,tenant,project,channel_names))
                except Exception:
                    return self.reply(503,{'error':'registry_unavailable'})
            if target.path == '/standalone/api/bugs':
                try:
                    params = parse_qs(target.query, keep_blank_values=True, strict_parsing=True)
                    from api.standalone_queries import list_parameters
                    raw,channel,search,limit=list_parameters(params)
                    from api.standalone_queries import list_bugs
                    return self.reply(200,list_bugs(dsn,tenant,project,raw,channel,search,limit))
                except ValueError:
                    return self.reply(400, {'error': 'invalid_request'})
                except Exception:
                    return self.reply(503, {'error': 'registry_unavailable'})
            match = re.fullmatch(r'/standalone/api/bugs/([0-9a-f-]+)/snapshot', target.path)
            if match and not target.query:
                try:
                    from api.standalone_queries import snapshot
                    result=snapshot(dsn,tenant,project,match.group(1),self.is_operator,operator is not None)
                    return self.reply(200,result) if result else self.reply(404,{'error':'not_found'})
                except ValueError:
                    return self.reply(400, {'error': 'invalid_request'})
                except Exception:
                    return self.reply(503, {'error': 'registry_unavailable'})
            if target.path in ('/standalone', '/standalone/'):
                path = DIST / 'index.html'
            elif re.fullmatch(r'/assets/[A-Za-z0-9_.-]+', target.path):
                path = DIST / 'assets' / target.path.rsplit('/', 1)[-1]
            else:
                return self.reply(404, {'error': 'not_found'})
            try:
                return self.reply(200, path.read_bytes(), mimetypes.guess_type(str(path))[0] or 'application/octet-stream')
            except OSError:
                return self.reply(404, {'error': 'not_found'})

        def do_POST(self):
            if self.authenticate() is not True: return
            if not self.is_operator: return self.reply(403, {'error':'operator_required'})
            match = re.fullmatch(r'/standalone/api/bugs/([0-9a-f-]+)/solution-review',self.path)
            if not match: return self.reply(404, {'error':'not_found'})
            host_header = self.headers.get('Host','')
            if not public_host and host_header not in (f'127.0.0.1:{self.server.server_port}',f'localhost:{self.server.server_port}'):
                return self.reply(403, {'error':'invalid_host'})
            origin = ('https://' if cert else 'http://') + host_header
            content_types = self.headers.get_all('Content-Type') or []
            if self.headers.get_all('Origin') != [origin] or len(content_types) != 1 or content_types[0].split(';')[0].strip() != 'application/json':
                return self.reply(403, {'error':'invalid_origin'})
            try:
                if len(self.headers.get_all('Content-Length') or []) != 1 or self.headers.get_all('Transfer-Encoding'):
                    raise ValueError('invalid body')
                size=int(self.headers.get('Content-Length','0'))
                if not 0<size<=4096: raise ValueError('invalid body')
                data=json.loads(self.rfile.read(size))
                if not isinstance(data,dict) or set(data)!={'revision','solution_sha256','decision','reason'}: raise ValueError('invalid review')
                from api.solution_review import review
                from security import Principal
                bug=str(uuid.UUID(match.group(1)))
                decision=review(Registry(dsn,tenant,project),bug,data['revision'],data['solution_sha256'],data['decision'],data['reason'],Principal(tenant,project,operator[0]))
                return self.reply(200, {'result':decision})
            except (ValueError,TypeError,UnicodeError): return self.reply(409, {'error':'review_not_allowed'})
            except Exception: return self.reply(503, {'error':'registry_unavailable'})

    server = ThreadingHTTPServer((host, port), Handler)
    if cert:
        try:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(cert, key)
            server.socket = context.wrap_socket(server.socket, server_side=True)
        except Exception:
            server.server_close()
            raise
    return server


if __name__ == '__main__':
    password_file = os.environ.get('REGISTRY_GUI_PASSWORD_FILE', '')
    anonymous_mode=os.environ.get('REGISTRY_GUI_LOCAL_ANONYMOUS','disabled')
    if anonymous_mode not in ('enabled','disabled'):raise ValueError('invalid local anonymous mode')
    password = Path(password_file).read_text(encoding='utf-8').rstrip('\r\n') if password_file else os.environ.get('REGISTRY_GUI_PASSWORD','')
    operator_user=os.environ.get('REGISTRY_GUI_OPERATOR_USER','')
    operator_path=os.environ.get('REGISTRY_GUI_OPERATOR_PASSWORD_FILE','')
    if bool(operator_user)!=bool(operator_path): raise ValueError('operator user and password file must be configured together')
    operator=(operator_user,Path(operator_path).read_text(encoding='utf-8').rstrip('\r\n')) if operator_user else None
    make_server(os.environ['REGISTRY_DATABASE_URL'], os.environ['REGISTRY_TENANT_ID'],
                os.environ['REGISTRY_PROJECT_ID'], os.environ.get('REGISTRY_GUI_USER',''),
                password, int(os.environ.get('REGISTRY_GUI_PORT', '55885')),
                host=os.environ.get('REGISTRY_GUI_BIND_HOST', '127.0.0.1'),
                cert=os.environ.get('REGISTRY_GUI_TLS_CERT') or None,
                key=os.environ.get('REGISTRY_GUI_TLS_KEY') or None,
                public_host=os.environ.get('REGISTRY_GUI_PUBLIC_HOST') or None,operator=operator,
                local_anonymous=anonymous_mode=='enabled').serve_forever()
