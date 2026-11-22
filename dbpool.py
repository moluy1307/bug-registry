"""Reuse of idle PostgreSQL connections per DSN.

connect(dsn) returns a context manager like psycopg's: the block runs in one transaction, which is
committed when the block ends and rolled back when it raises. The connection then goes back to a
small idle list instead of being closed. A broken connection, or one left inside a transaction, is
closed instead. Only plain transactional connections are reused; callers that need autocommit or
session state (advisory session locks) open their own.
"""
import threading

import psycopg
from psycopg.rows import dict_row

MAX_IDLE = 8
_idle = {}
_lock = threading.Lock()


class _Lease:
    def __init__(self, dsn):
        self.dsn = dsn
        self.conn = None

    def __enter__(self):
        with _lock:
            stack = _idle.get(self.dsn)
            self.conn = stack.pop() if stack else None
        if self.conn is None or self.conn.closed:
            self.conn = psycopg.connect(self.dsn, row_factory=dict_row, connect_timeout=5)
        return self.conn

    def __exit__(self, kind, value, tb):
        conn = self.conn
        try:
            if kind is None:
                conn.commit()
            else:
                conn.rollback()
        except Exception:
            conn.close()
            if kind is None:
                raise
            return False
        if conn.closed or conn.info.transaction_status != psycopg.pq.TransactionStatus.IDLE:
            conn.close()
            return False
        with _lock:
            stack = _idle.setdefault(self.dsn, [])
            if len(stack) < MAX_IDLE:
                stack.append(conn)
                conn = None
        if conn is not None:
            conn.close()
        return False


def connect(dsn):
    return _Lease(dsn)
