"""Explicit configuration for the optional, fixed-project GUI API.

TLS must terminate at a trusted, private reverse proxy or the application
listener.  Never enable anonymous access in this bootstrap.
"""
import base64
import json
from pathlib import Path
import re
from api.standalone_auth import StandaloneAuth


def from_env(env, dsn):
    mode = env.get('REGISTRY_FASTAPI_STANDALONE', 'disabled')
    if mode == 'disabled': return None, None, None, False
    if mode != 'enabled': raise ValueError('invalid standalone mode')
    tenant = env.get('REGISTRY_TENANT_ID', '')
    project = env.get('REGISTRY_PROJECT_ID', '')
    user = env.get('REGISTRY_GUI_USER', '')
    password_file = env.get('REGISTRY_GUI_PASSWORD_FILE', '')
    host = env.get('REGISTRY_GUI_PUBLIC_HOST', '')
    if (not dsn or not tenant or not project or not user or ':' in user or not password_file
            or not re.fullmatch(r'[A-Za-z0-9.-]+(?::[0-9]{1,5})?', host)
            or env.get('REGISTRY_GUI_HTTPS_ENFORCED') != 'enabled'):
        raise ValueError('standalone requires scoped configuration, pinned host and HTTPS')
    password = Path(password_file).read_text(encoding='utf-8').rstrip('\r\n')
    if len(password) < 16 or any(ord(c) < 32 for c in user + password): raise ValueError('invalid viewer credential')
    expected = ('Basic ' + base64.b64encode((user + ':' + password).encode()).decode()).encode()
    operator_user = env.get('REGISTRY_GUI_OPERATOR_USER', '')
    operator_file = env.get('REGISTRY_GUI_OPERATOR_PASSWORD_FILE', '')
    if bool(operator_user) != bool(operator_file): raise ValueError('operator credential incomplete')
    operator_auth = None
    if operator_user:
        operator_password = Path(operator_file).read_text(encoding='utf-8').rstrip('\r\n')
        if (operator_user == user or ':' in operator_user or len(operator_password) < 16
                or any(ord(c) < 32 for c in operator_user + operator_password)):
            raise ValueError('invalid operator credential')
        operator_auth = ('Basic ' + base64.b64encode((operator_user + ':' + operator_password).encode()).decode()).encode()
    try:
        names = json.loads(env.get('REGISTRY_GUI_CHANNEL_NAMES', '') or '{}')
        if (not isinstance(names, dict) or len(names) > 500 or any(
                not isinstance(k, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,200}', k)
                or not isinstance(v, str) or not v.strip() or len(v) > 100 or not v.isprintable()
                for k, v in names.items())): raise ValueError()
    except (ValueError, TypeError): raise ValueError('invalid server channel names') from None
    return (dsn, tenant, project, names), StandaloneAuth(expected, operator_auth, host), operator_user or None, True
