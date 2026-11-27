"""Bounded retention purge for one tenant/project. It deletes nothing unless a period is set.

Each period is a setting in whole days; unset or empty means keep forever. The periods are the user's
decision before any environment change, so there are no built-in values. Age is measured with the
database clock against a time the registry itself recorded, never against sender time.

| Setting | Rows | Age column |
|---|---|---|
| RETENTION_INBOX_DAYS | finished inbox deliveries that are not a dead letter or quarantined | processed_at |
| RETENTION_DEAD_LETTER_DAYS | parked deliveries, dead-lettered contract receipts, outbox dead letters | parked_at, processed_at, failed_at |
| RETENTION_QUARANTINE_DAYS | quarantined contract receipts | processed_at |
| RETENTION_OUTBOX_DAYS | delivered outbox rows | delivered_at |
| RETENTION_IDEMPOTENCY_DAYS | idempotency keys of human writes | created_at |
| RETENTION_SEMANTIC_IDENTITY_DAYS | semantic identities of contract deliveries | retain_until (set at receipt) |

Pending inbox deliveries and undelivered outbox rows are never purged. A semantic identity is deleted
only after the retain_until the inbox stored with it, which is null (kept forever) when no identity
period was set at receipt; RETENTION_SEMANTIC_IDENTITY_DAYS must be set for this process to purge any.
The inbox row is also the delivery-ID replay record, so RETENTION_INBOX_DAYS may not be shorter than
RETENTION_SEMANTIC_IDENTITY_DAYS when both are set: a redrive inside the identity period must still find
its delivery. Each run deletes at most `batch` rows per statement and stops at `deadline_s`.
"""
import os
import time

import psycopg

SETTINGS = ('RETENTION_INBOX_DAYS', 'RETENTION_SEMANTIC_IDENTITY_DAYS', 'RETENTION_IDEMPOTENCY_DAYS',
            'RETENTION_QUARANTINE_DAYS', 'RETENTION_DEAD_LETTER_DAYS', 'RETENTION_OUTBOX_DAYS',
            'RETENTION_GITLAB_NATIVE_BODY_DAYS','RETENTION_GOCLAW_REJECTED_DRAFT_DAYS')

AGED = '{c} IS NOT NULL AND {c} < now() - make_interval(days => %s)'
AGED_EPOCH = '{c} IS NOT NULL AND {c} < extract(epoch FROM now()) - %s::int * 86400'
NOT_HELD = "status IS DISTINCT FROM 'dead_letter' AND status IS DISTINCT FROM 'quarantined'"
# (metric table label, setting, table, condition, takes the period). Fixed strings only, never input.
TARGETS = (
    ('inbox', 'RETENTION_INBOX_DAYS', 'inbox', AGED.format(c='processed_at') + ' AND parked_at IS NULL AND ' + NOT_HELD, True),
    ('inbox_parked', 'RETENTION_DEAD_LETTER_DAYS', 'inbox', AGED.format(c='parked_at') + ' AND processed_at IS NULL', True),
    ('inbox_dead_letters', 'RETENTION_DEAD_LETTER_DAYS', 'inbox', AGED.format(c='processed_at') + " AND status = 'dead_letter'", True),
    ('inbox_quarantined', 'RETENTION_QUARANTINE_DAYS', 'inbox', AGED.format(c='processed_at') + " AND status = 'quarantined'", True),
    ('outbox_dead_letters', 'RETENTION_DEAD_LETTER_DAYS', 'dead_letters', AGED.format(c='failed_at'), True),
    ('outbox_delivered', 'RETENTION_OUTBOX_DAYS', 'outbox', AGED.format(c='delivered_at'), True),
    ('idempotency_keys', 'RETENTION_IDEMPOTENCY_DAYS', 'idempotency_keys', AGED_EPOCH.format(c='created_at'), True),
    ('semantic_identities', 'RETENTION_SEMANTIC_IDENTITY_DAYS', 'inbox_identities',
     'retain_until IS NOT NULL AND retain_until < extract(epoch FROM now())', False),
    ('goclaw_rejected_drafts','RETENTION_GOCLAW_REJECTED_DRAFT_DAYS','goclaw_solution_draft',
     AGED.format(c='created_at')+" AND state='rejected'",True),
)


def periods(env=None):
    """Parse the settings; raise ValueError (and so purge nothing) on any invalid value."""
    env = os.environ if env is None else env
    out = {}
    for name in SETTINGS:
        raw = env.get(name, '').strip()
        if not raw:
            continue
        if not raw.isdigit() or int(raw) < 1:
            raise ValueError('%s must be a whole number of days, at least 1' % name)
        out[name] = int(raw)
    inbox, identity = out.get('RETENTION_INBOX_DAYS'), out.get('RETENTION_SEMANTIC_IDENTITY_DAYS')
    if inbox is not None and identity is not None and inbox < identity:
        raise ValueError('RETENTION_INBOX_DAYS may not be shorter than RETENTION_SEMANTIC_IDENTITY_DAYS')
    return out


def purge(dsn, tenant_id, project_id, env=None, batch=1000, deadline_s=10.0):
    """Delete expired rows of one scope. Returns {table label: rows deleted}; every label is present."""
    if not all(isinstance(x, str) and x.strip() for x in (tenant_id, project_id)):
        raise ValueError('scope required')
    if not 1 <= batch <= 10000 or deadline_s <= 0:
        raise ValueError('invalid purge bounds')
    settings = periods(env)
    deleted = {label: 0 for label, *_ in TARGETS}
    stop = time.monotonic() + deadline_s
    # Fail fast on an unreachable database instead of the OS connect timeout (tens of seconds).
    with psycopg.connect(dsn, autocommit=True, connect_timeout=5) as db:
        for label, setting, table, condition, takes_days in TARGETS:
            days = settings.get(setting)
            if days is None:
                continue
            sql = ('DELETE FROM {t} WHERE ctid IN (SELECT ctid FROM {t} WHERE tenant_id=%s AND project_id=%s AND {w} LIMIT %s)'
                   ).format(t=table, w=condition)
            params = (tenant_id, project_id, *((days,) if takes_days else ()), batch)
            while time.monotonic() < stop:
                count = db.execute(sql, params).rowcount
                deleted[label] += count
                if count < batch:
                    break
    return deleted


def metrics(totals):
    lines = ['# TYPE retention_purged_total counter\n']
    lines += ['retention_purged_total{table="%s"} %d\n' % (label, totals.get(label, 0)) for label, *_ in TARGETS]
    return ''.join(lines)
