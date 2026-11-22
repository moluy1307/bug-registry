"""Run one registry process with its HTTP listeners on REGISTRY_BIND_HOST instead of loopback.

    python deploy/bind.py server.py | outbox.py | containment.py | api/jobs.py [args...]

server.py, outbox.py and containment.py bind 127.0.0.1 in source. In a container that address is
reachable from nothing else, so the relay-origin proxy cannot reach the API and the monitoring network
cannot scrape the workers. Until those processes read a bind setting themselves, this launcher swaps
`http.server.ThreadingHTTPServer` for a subclass that moves a 127.0.0.1 bind to REGISTRY_BIND_HOST
(unset: loopback, so nothing changes) and then runs the script as __main__. Any other address is kept.
"""
import http.server
import ipaddress
import os
import runpy
import sys

LOOPBACK = '127.0.0.1'


def bind_host(env):
    host = env.get('REGISTRY_BIND_HOST', '').strip() or LOOPBACK
    ipaddress.ip_address(host)  # a name or a malformed value stops the process before it serves
    return host


def install(host):
    base = http.server.ThreadingHTTPServer

    class Bound(base):
        def __init__(self, address, handler, *args, **kwargs):
            if address[0] == LOOPBACK:
                address = (host, *address[1:])
            super().__init__(address, handler, *args, **kwargs)

    http.server.ThreadingHTTPServer = Bound
    return Bound


def main(argv=None, env=None):
    argv = sys.argv[1:] if argv is None else argv
    env = os.environ if env is None else env
    if not argv or not argv[0].endswith('.py'):
        sys.exit('usage: bind.py SCRIPT.py [args...]')
    try:
        host = bind_host(env)
    except ValueError:
        sys.exit('registry process not started: REGISTRY_BIND_HOST must be an IP address')
    install(host)
    script = os.path.abspath(argv[0])
    sys.argv = [script, *argv[1:]]
    sys.path.insert(0, os.path.dirname(script))
    runpy.run_path(script, run_name='__main__')


if __name__ == '__main__':
    main()
