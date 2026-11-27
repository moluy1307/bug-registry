"""Run one status worker per tenant/project, using a configured relay adapter."""
import logging
import os
import sys
import time
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from coincurve import PublicKeyXOnly
from registry import Registry
from status_message.settings import worker_settings
from status_message.worker import StatusStore, StatusWorker, metrics_text


def main(env=None, poster_factory=None):
    env = os.environ if env is None else env
    try:
        settings = worker_settings(env)
        dsn = env.get('REGISTRY_DATABASE_URL', '').strip()
        tenant = env.get('REGISTRY_TENANT_ID', '').strip()
        project = env.get('REGISTRY_PROJECT_ID', '').strip()
        if not all((dsn, tenant, project)):
            raise ValueError('status worker requires database and scope')
        if poster_factory is None:
            # The relay adapter is delivered separately and must enforce call deadlines.
            from status_message.relay_adapter import make_poster
            poster_factory = make_poster
        poster = poster_factory(settings.relay_url, settings.bot_secret_key)
        worker = StatusWorker(StatusStore(dsn, tenant, project), Registry(dsn, tenant, project),
                              poster, edit_interval=settings.edit_interval,
                              bot_pubkey=PublicKeyXOnly.from_secret(bytes.fromhex(settings.bot_secret_key)).format().hex(),
                              rate_per_minute=settings.rate_per_minute)
        class Metrics(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path != '/metrics':
                    self.send_error(404)
                    return
                data = metrics_text(worker.metrics).encode()
                self.send_response(200)
                self.send_header('Content-Type', 'text/plain; version=0.0.4')
                self.send_header('Content-Length', str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            def log_message(self, *args):
                pass
        metrics = ThreadingHTTPServer((env.get('REGISTRY_STATUS_METRICS_HOST', '127.0.0.1'),
                                       int(env.get('REGISTRY_STATUS_METRICS_PORT', '56798'))), Metrics)
        threading.Thread(target=metrics.serve_forever, daemon=True).start()
    except Exception:
        # Do not log exceptions from factories or settings: they might contain secrets.
        if not env.get('REGISTRY_BUZZ_RELAY_URL', '').strip() or not env.get('REGISTRY_BOT_SECRET_KEY', '').strip():
            print('status worker requires relay URL and bot key', file=sys.stderr)
        else:
            print('status worker configuration or relay adapter unavailable', file=sys.stderr)
        return 1
    try:
        while True:
            try:
                result = worker.run_once()
            except Exception:
                logging.error('status worker iteration failed; retrying')
                time.sleep(1)
                continue
            if result == 'empty':
                time.sleep(1)
            else:
                logging.info('status worker metrics %s', worker.metrics)
    except KeyboardInterrupt:
        return 0
    finally:
        metrics.shutdown()
        metrics.server_close()


if __name__ == '__main__':
    logging.basicConfig(level=logging.INFO)
    sys.exit(main())
