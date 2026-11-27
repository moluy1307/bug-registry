"""Read-only, pinned GoClaw PostgreSQL call lookup for manual recovery.

The database credential must have SELECT only on the required columns. Absence
is never proof of non-execution; this resolver never submits or retries a call.
"""
import uuid
import psycopg
from psycopg.rows import dict_row

class GoClawPGResolver:
    def __init__(self,dsn,tenant,webhook,agent):
        self.dsn=dsn
        self.tenant,self.webhook,self.agent=(str(uuid.UUID(str(v))) for v in (tenant,webhook,agent))
        if not isinstance(dsn,str) or not dsn:raise ValueError('GoClaw read-only DSN required')
    def lookup(self,key):
        key=str(uuid.UUID(str(key)))
        with psycopg.connect(self.dsn,connect_timeout=3,row_factory=dict_row) as db:
            db.execute('SET TRANSACTION READ ONLY')
            db.execute("SET LOCAL statement_timeout='3s'")
            rows=db.execute('''SELECT c.id,c.agent_id,c.idempotency_key,c.request_payload->>'body_hash' AS body_hash
              FROM webhook_calls c JOIN webhooks w ON (w.tenant_id,w.id)=(c.tenant_id,c.webhook_id)
              WHERE c.tenant_id=%s AND c.webhook_id=%s AND c.idempotency_key=%s
                AND c.agent_id=%s AND c.mode='async' LIMIT 2''',
              (self.tenant,self.webhook,key,self.agent)).fetchall()
        if len(rows)!=1:return None
        row=rows[0]
        return {'key':row['idempotency_key'],'request_sha256':row['body_hash'],
                'agent_id':str(row['agent_id']),'call_id':str(row['id'])}
