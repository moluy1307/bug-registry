"""Scheduled jobs of one tenant/project: inbox replay and the retention purge.

Run one process per scope, next to that scope's outbox worker and containment worker:

    REGISTRY_DATABASE_URL=... REGISTRY_TENANT_ID=... REGISTRY_PROJECT_ID=... python api/jobs.py

The scheduled deployment recheck is not here: the containment worker of the scope (`containment.py`)
runs it every RECHECK_INTERVAL_SECONDS. Every RECHECK_INTERVAL_SECONDS (default 300) this process runs,
each job on its own so one failure does not skip the other:

1. `inbox.replay_pending` with the processor given to `Jobs`. The process wires `ingest_processor` when
   REGISTRY_INBOX_REPLAY=enabled (GitLab receipts; other kinds park) and counts the run as skipped when
   it is disabled. The setting has no default: one of the two must be chosen.
2. `retention.purge`, which deletes nothing unless a RETENTION_* period is set. It includes the semantic
   identities and the idempotency keys.

The scheduled Buzz post reconciliation (`buzz_reconcile`) has a hook but nothing to wire: there is no
durable post store and no relay client in the service, so REGISTRY_BUZZ_RECONCILE may only be disabled.

It serves Prometheus text on REGISTRY_JOBS_METRICS_HOST:REGISTRY_JOBS_METRICS_PORT/metrics (0 picks a free port) and
prints `ready metrics_port=<port>` once serving. Like the workers it exits non-zero, before serving,
when its scope or a setting is missing or invalid, so the stack restarts it a bounded number of times.
"""
import os
from datetime import datetime
import signal
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
for _path in (os.path.dirname(HERE), HERE):
    if _path not in sys.path:
        sys.path.insert(0, _path)

import inbox  # noqa: E402
import retention  # noqa: E402

JOBS = ('inbox_replay', 'retention_purge', 'graylog_sweep', 'buzz_reconcile')


class Jobs:
    def __init__(self, dsn, tenant_id, project_id, replay_process=None, env=None, sweep=None, reconcile=None):
        if not all(isinstance(x, str) and x.strip() for x in (dsn, tenant_id, project_id)):
            raise ValueError('scope required')
        self.env = os.environ if env is None else env
        retention.periods(self.env)  # refuse to start on an invalid period
        self.dsn, self.tenant_id, self.project_id = dsn, tenant_id, project_id
        self.replay_process = replay_process
        self.sweep, self.reconcile = sweep, reconcile
        self.lock = threading.Lock()
        self.runs = {(job, outcome): 0 for job in JOBS for outcome in ('ok', 'failed', 'skipped')}
        self.replayed = 0
        self.purged = {}
        self.last_success = {job: 0.0 for job in JOBS}

    def run_once(self):
        """Run each job once; returns {job: outcome}. A failing job is counted and does not stop the other."""
        outcomes = {}
        for job in ('inbox_replay', 'retention_purge'):
            try:
                result = getattr(self, '_' + job)()
            except Exception as exc:  # reported by type only, never with row content
                outcomes[job] = 'failed:' + type(exc).__name__
                self._count(job, 'failed')
                continue
            outcome = 'skipped' if result is None else 'ok'
            outcomes[job] = outcome
            self._count(job, outcome)
            if outcome == 'ok':
                with self.lock:
                    self.last_success[job] = time.time()
        for name, operation in (('graylog_sweep', self._sweep if self.sweep else None), ('buzz_reconcile', self.reconcile)):
            if operation is None:
                self._count(name, 'skipped')
                continue
            try:
                result = operation()
                failed = name == 'graylog_sweep' and result not in ('ok', 'window_open')
                outcomes[name] = result if name == 'graylog_sweep' else 'ok'
                self._count(name, 'failed' if failed else 'ok')
                if not failed:
                    with self.lock: self.last_success[name] = time.time()
            except Exception as exc:
                outcomes[name] = 'failed:' + type(exc).__name__
                self._count(name, 'failed')
        return outcomes

    def _sweep(self):
        sweeps = self.sweep if isinstance(self.sweep, list) else [self.sweep]
        outcome = 'ok'
        for sweep in sweeps:
            for _ in range(20):
                result = sweep.run_once()
                if result == 'window_open': break
                if result not in ('ok', 'dead_letter'):
                    outcome = result
                    break
                if result == 'dead_letter': outcome = result
        return outcome

    def _inbox_replay(self):
        if self.replay_process is None:
            return None
        count = inbox.replay_pending(self.dsn, self.tenant_id, self.project_id, self.replay_process)
        with self.lock:
            self.replayed += count
        return count

    def _retention_purge(self):
        deleted = retention.purge(self.dsn, self.tenant_id, self.project_id, self.env)
        with self.lock:
            for label, n in deleted.items():
                self.purged[label] = self.purged.get(label, 0) + n
        return deleted

    def _count(self, job, outcome):
        with self.lock:
            self.runs[(job, outcome)] += 1

    def metrics(self):
        with self.lock:
            runs, replayed, purged, last = dict(self.runs), self.replayed, dict(self.purged), dict(self.last_success)
        out = ['# TYPE registry_job_runs_total counter\n']
        out += ['registry_job_runs_total{job="%s",outcome="%s"} %d\n' % (j, o, n) for (j, o), n in sorted(runs.items())]
        out.append('# TYPE registry_inbox_replayed_total counter\nregistry_inbox_replayed_total %d\n' % replayed)
        out.append('# TYPE registry_job_last_success_timestamp_seconds gauge\n')
        out += ['registry_job_last_success_timestamp_seconds{job="%s"} %f\n' % (j, t) for j, t in sorted(last.items())]
        out.append(retention.metrics(purged))
        if self.sweep:
            sweeps = self.sweep if isinstance(self.sweep, list) else [self.sweep]
            totals, outcomes = {}, {}
            ages, dead = [], []
            for sweep in sweeps:
                for name, value in sweep.metrics.items(): totals[name] = totals.get(name, 0) + value
                for name, value in sweep.outcomes.items(): outcomes[name] = outcomes.get(name, 0) + value
                if hasattr(sweep, 'key'):
                    label = sweep.key[2].replace('\\', '\\\\').replace('"', '\\"').replace('\n', '\\n')
                    age = max(0, time.time() - datetime.fromisoformat(sweep.watermark()).timestamp())
                    ages.append('registry_graylog_sweep_watermark_age_seconds{stream="%s"} %f\n' % (label, age))
                    dead.append('registry_graylog_sweep_dead_letters{stream="%s"} %d\n' % (label, sweep.dead_letters()))
            out.append('# TYPE registry_graylog_sweep_watermark_age_seconds gauge\n')
            out.extend(ages)
            out.append('# TYPE registry_graylog_sweep_dead_letters gauge\n')
            out.extend(dead)
            for name, value in sorted(totals.items()):
                out.append('# TYPE registry_graylog_%s_total counter\nregistry_graylog_%s_total %d\n' % (name, name, value))
            out.append('# TYPE registry_graylog_sweep_outcomes_total counter\n')
            for name, value in sorted(outcomes.items()):
                out.append('registry_graylog_sweep_outcomes_total{reason="%s"} %d\n' % (name, value))
        return ''.join(out)


def sweeps_from_env(env):
    names = ('REGISTRY_GRAYLOG_URL', 'REGISTRY_GRAYLOG_TOKEN', 'REGISTRY_GRAYLOG_STREAMS', 'REGISTRY_GRAYLOG_STATE_FILE', 'REGISTRY_GRAYLOG_INITIAL')
    if env.get('REGISTRY_GRAYLOG_SWEEP') not in ('enabled', 'disabled'):
        raise ValueError('REGISTRY_GRAYLOG_SWEEP must be enabled or disabled')
    present = [bool(env.get(name, '').strip()) for name in names]
    if env.get('REGISTRY_GRAYLOG_SWEEP') == 'disabled':
        if any(present): raise ValueError('disabled Graylog sweep cannot have connection settings')
        return []
    if not any(present): raise ValueError('configure Graylog sweep or set REGISTRY_GRAYLOG_SWEEP=disabled')
    if not all(present): raise ValueError('all Graylog sweep settings required')
    from graylog_search import GraylogSearch
    from graylog_sweep import Sweep
    from registry import Registry
    streams = env[names[2]].split(',')
    if any(not x.isalnum() for x in streams) or len(set(streams)) != len(streams): raise ValueError('invalid Graylog streams')
    client = GraylogSearch(env[names[0]], env[names[1]])
    registry = Registry(env['REGISTRY_DATABASE_URL'], env['REGISTRY_TENANT_ID'], env['REGISTRY_PROJECT_ID'], inline_containment=False)
    settle = int(env.get('REGISTRY_GRAYLOG_SETTLE_SECONDS', '600'))
    max_rows = int(env.get('REGISTRY_GRAYLOG_MAX_ROWS', '10000'))
    window = int(env.get('REGISTRY_GRAYLOG_WINDOW_SECONDS', '300'))
    return [Sweep(env[names[3]], env['REGISTRY_TENANT_ID'], env['REGISTRY_PROJECT_ID'], stream, env[names[4]], client, registry, window_seconds=window, settle_seconds=settle, max_rows=max_rows) for stream in streams]

def main(env=None):
    env = os.environ if env is None else env
    missing = [n for n in ('REGISTRY_DATABASE_URL', 'REGISTRY_TENANT_ID', 'REGISTRY_PROJECT_ID') if not env.get(n, '').strip()]
    if missing:
        sys.exit('registry jobs not started: %s missing or empty; run one jobs process per tenant/project' % ', '.join(missing))
    try:
        interval = float(env.get('RECHECK_INTERVAL_SECONDS', '300'))
        if not 1 <= interval <= 86400:
            raise ValueError('RECHECK_INTERVAL_SECONDS must be between 1 and 86400')
        sweeps = sweeps_from_env(env)
        retention.periods(env)
        replay = env.get('REGISTRY_INBOX_REPLAY')
        if replay not in ('enabled', 'disabled'):
            raise ValueError('REGISTRY_INBOX_REPLAY must be enabled or disabled')
        if env.get('REGISTRY_BUZZ_RECONCILE', 'disabled') != 'disabled':
            raise ValueError('REGISTRY_BUZZ_RECONCILE must be disabled: no Buzz post store or relay client is wired')
        process = None
        if replay == 'enabled':
            from ingest_processor import processor
            process = processor(env['REGISTRY_DATABASE_URL'])
        jobs = Jobs(env['REGISTRY_DATABASE_URL'], env['REGISTRY_TENANT_ID'], env['REGISTRY_PROJECT_ID'], replay_process=process,
                    env=env, sweep=sweeps or None)
        port = int(env.get('REGISTRY_JOBS_METRICS_PORT', '0'))
    except ValueError as exc:
        sys.exit('registry jobs not started: %s' % exc)
    if len(sys.argv) > 1 and sys.argv[1] == 'replay-graylog':
        if len(sys.argv) != 4: sys.exit('usage: jobs.py replay-graylog STREAM ID')
        selected = next((s for s in sweeps if s.key[2] == sys.argv[2]), None)
        if selected is None: sys.exit('stream not configured')
        try:
            result = selected.replay_dead_letter(int(sys.argv[3]))
        except (RuntimeError, ValueError) as exc:
            sys.exit(str(exc))
        print(result)
        if result != 'ok': sys.exit(1)
        return
    stop = threading.Event()

    class Metrics(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path != '/metrics':
                self.send_response(404); self.end_headers(); return
            data = jobs.metrics().encode()
            self.send_response(200); self.send_header('Content-Type', 'text/plain; version=0.0.4'); self.end_headers(); self.wfile.write(data)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer((env.get('REGISTRY_JOBS_METRICS_HOST', '127.0.0.1'), port), Metrics)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    print('ready metrics_port=%d' % server.server_port, flush=True)
    try:
        while not stop.is_set():
            outcomes = jobs.run_once()
            print('run ' + ' '.join('%s=%s' % kv for kv in outcomes.items()), flush=True)
            stop.wait(interval)
    finally:
        server.shutdown()
        server.server_close()


if __name__ == '__main__':
    main()
