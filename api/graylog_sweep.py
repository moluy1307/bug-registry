"""Durable scoped Graylog window sweep and parked-window replay."""
import hashlib
import sqlite3
import sys
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ingest'))
import graylog

REASONS = ('window_open', 'window_truncated', 'incomplete_search', 'unstable_search',
           'search_error', 'invalid_bounds', 'chain_exceeds_lookback', 'registry_error')

class Sweep:
    def __init__(self, path, tenant, project, stream, initial, client, registry, window_seconds=300, max_attempts=5, settle_seconds=600, max_rows=10000):
        if not all((path, tenant, project, stream)) or not 1 <= window_seconds <= 3600 or max_attempts < 1 or not 0 <= settle_seconds <= 86400 or not 1 <= max_rows <= 10000:
            raise ValueError('scope, stream, state file and positive limits required')
        start = datetime.fromisoformat(initial.replace('Z', '+00:00'))
        if start.tzinfo is None: raise ValueError('initial watermark needs timezone')
        self.path, self.key = path, (tenant, project, stream)
        self.client, self.registry, self.window_seconds, self.max_attempts = client, registry, window_seconds, max_attempts
        self.settle_seconds, self.max_rows = settle_seconds, max_rows
        self.metrics = {}
        self.outcomes = dict.fromkeys(REASONS, 0)
        with closing(sqlite3.connect(path)) as db, db:
            db.execute('CREATE TABLE IF NOT EXISTS sweep_watermarks (tenant TEXT, project TEXT, stream TEXT, watermark TEXT NOT NULL, PRIMARY KEY (tenant, project, stream))')
            db.execute('CREATE TABLE IF NOT EXISTS sweep_attempts (tenant TEXT, project TEXT, stream TEXT, start TEXT, attempts INTEGER NOT NULL, PRIMARY KEY (tenant, project, stream, start))')
            db.execute('CREATE TABLE IF NOT EXISTS sweep_dead_letters (id INTEGER PRIMARY KEY, tenant TEXT, project TEXT, stream TEXT, start TEXT, end TEXT, reason TEXT, attempts INTEGER)')
            db.execute('INSERT OR IGNORE INTO sweep_watermarks VALUES (?,?,?,?)', (*self.key, start.astimezone(timezone.utc).isoformat()))

    def watermark(self):
        with closing(sqlite3.connect(self.path)) as db:
            return db.execute('SELECT watermark FROM sweep_watermarks WHERE tenant=? AND project=? AND stream=?', self.key).fetchone()[0]

    def dead_letters(self):
        with closing(sqlite3.connect(self.path)) as db:
            return db.execute('SELECT count(*) FROM sweep_dead_letters WHERE tenant=? AND project=? AND stream=?', self.key).fetchone()[0]

    def _ingest(self, start, end, now):
        ident = hashlib.sha256(('%s:%s:%s:%s:%s' % (*self.key, start, end)).encode()).hexdigest()
        payload = {'event': {'id': ident, 'replay_info': {'streams': [self.key[2]], 'timerange_start': start, 'timerange_end': end}}}
        failures = []
        try:
            graylog.ingest(payload, self.client, self.registry, metrics=self.metrics, failures=failures, now=(now or datetime.now(timezone.utc)) - timedelta(seconds=self.settle_seconds), max_rows=self.max_rows)
            if failures: raise ValueError('registry_error')
        except Exception as exc:
            reason = failures[-1].get('reason') if failures else str(exc)
            if reason not in REASONS: reason = 'registry_error' if failures else 'search_error'
            self.outcomes[reason] += 1
            return reason
        return 'ok'

    def run_once(self, now=None):
        with closing(sqlite3.connect(self.path, timeout=1)) as db:
            db.execute('BEGIN IMMEDIATE')
            start = db.execute('SELECT watermark FROM sweep_watermarks WHERE tenant=? AND project=? AND stream=?', self.key).fetchone()[0]
            end = (datetime.fromisoformat(start) + timedelta(seconds=self.window_seconds)).isoformat()
            reason = self._ingest(start, end, now)
            if reason == 'window_open':
                db.commit(); return reason
            if reason != 'ok':
                db.execute('INSERT INTO sweep_attempts VALUES (?,?,?,?,1) ON CONFLICT (tenant,project,stream,start) DO UPDATE SET attempts=attempts+1', (*self.key, start))
                attempts = db.execute('SELECT attempts FROM sweep_attempts WHERE tenant=? AND project=? AND stream=? AND start=?', (*self.key, start)).fetchone()[0]
                if reason not in ('window_truncated', 'invalid_bounds', 'chain_exceeds_lookback') and attempts < self.max_attempts:
                    db.commit(); return reason
                db.execute('INSERT INTO sweep_dead_letters (tenant,project,stream,start,end,reason,attempts) VALUES (?,?,?,?,?,?,?)', (*self.key, start, end, reason, attempts))
                reason = 'dead_letter'
            db.execute('DELETE FROM sweep_attempts WHERE tenant=? AND project=? AND stream=? AND start=?', (*self.key, start))
            db.execute('UPDATE sweep_watermarks SET watermark=? WHERE tenant=? AND project=? AND stream=?', (end, *self.key))
            db.commit()
            return reason

    def replay_dead_letter(self, ident, now=None):
        with closing(sqlite3.connect(self.path, timeout=120)) as db:
            try:
                db.execute('BEGIN IMMEDIATE')
            except sqlite3.OperationalError as exc:
                raise RuntimeError('Graylog state is busy; retry replay') from exc
            row = db.execute('SELECT start,end FROM sweep_dead_letters WHERE id=? AND tenant=? AND project=? AND stream=?', (ident, *self.key)).fetchone()
            if not row: raise ValueError('parked window not found')
            result = self._ingest(*row, now)
            if result == 'ok': db.execute('DELETE FROM sweep_dead_letters WHERE id=?', (ident,))
            db.commit()
            return result
