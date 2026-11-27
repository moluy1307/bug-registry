"""Opt-in native GitLab MR receipt; pending processing, never a production claim."""
import hashlib
import hmac
import json
import os
import re
import time
import uuid
import psycopg
import inbox


def receive(dsn, token, delivery, event_header, body):
    if os.environ.get('REGISTRY_GITLAB_NATIVE_ENABLED') != 'enabled':
        raise LookupError('disabled')
    secret,tenant,project=(os.environ.get('REGISTRY_WEBHOOK_GITLAB_NATIVE'+suffix,'') for suffix in ('','_TENANT','_PROJECT'))
    pin=os.environ.get('REGISTRY_GITLAB_NATIVE_PROJECT_ID','')
    normalized=os.environ.get('REGISTRY_WEBHOOK_GITLAB','')
    if not all((secret,tenant,project,normalized)) or secret == normalized or not re.fullmatch(r'[0-9]+',pin): raise PermissionError('configuration')
    if not isinstance(token,str) or not hmac.compare_digest(secret.encode(),token.encode()): raise PermissionError('token')
    try:
        if str(uuid.UUID(delivery)) != delivery.lower(): raise ValueError('delivery')
        event=json.loads(body)
        if not isinstance(event,dict) or not isinstance(event.get('project'),dict): raise ValueError('event')
        if str(event['project'].get('id')) != pin: raise PermissionError('project')
        if (event_header,event.get('object_kind')) not in (('Merge Request Hook','merge_request'),('Issue Hook','issue')): raise ValueError('event')
    except (TypeError,ValueError,UnicodeDecodeError,AttributeError):
        raise ValueError('invalid event') from None
    digest=hashlib.sha256(body).hexdigest()
    with psycopg.connect(dsn,connect_timeout=5) as db:
        row=db.execute('''INSERT INTO gitlab_native_inbox
            (tenant_id,project_id,delivery_id,body_hash,body) VALUES (%s,%s,%s,%s,%s)
            ON CONFLICT DO NOTHING RETURNING body_hash''',(tenant,project,delivery,digest,body)).fetchone()
        if row is None:
            row=db.execute('SELECT body_hash FROM gitlab_native_inbox WHERE tenant_id=%s AND project_id=%s AND delivery_id=%s',
                           (tenant,project,delivery)).fetchone()
            if not row or row[0] != digest: raise inbox.DeliveryConflict('delivery body changed')
    return {'accepted':True,'processing':'pending'}


def backlog(dsn,tenant,project):
    """Return scoped outstanding counts without exposing webhook contents."""
    with psycopg.connect(dsn,connect_timeout=5) as db:
        pending,parked=db.execute('''SELECT
            count(*) FILTER (WHERE processed_at IS NULL AND parked_at IS NULL),
            count(*) FILTER (WHERE processed_at IS NULL AND parked_at IS NOT NULL)
            FROM gitlab_native_inbox WHERE tenant_id=%s AND project_id=%s''',(tenant,project)).fetchone()
    return {'pending':pending,'parked':parked}


def redact_processed(dsn,tenant,project,days,batch=500):
    """Erase old processed bodies, retaining receipt IDs and hashes for replay safety."""
    if not tenant or not project or type(days) is not int or days<1 or not 1<=batch<=1000:
        raise ValueError('invalid native body retention')
    with psycopg.connect(dsn,connect_timeout=5) as db:
        result=db.execute('''UPDATE gitlab_native_inbox SET body=%s,body_redacted_at=now()
            WHERE ctid IN (SELECT ctid FROM gitlab_native_inbox
              WHERE tenant_id=%s AND project_id=%s AND processed_at IS NOT NULL
                AND parked_at IS NULL AND body_redacted_at IS NULL
                AND processed_at < now()-make_interval(days => %s)
              ORDER BY processed_at LIMIT %s FOR UPDATE SKIP LOCKED)''',
              (b'',tenant,project,days,batch))
        return result.rowcount


def requeue_parked(dsn,tenant,project,delivery,actor,reason):
    """Operator-only primitive; the caller must authenticate and authorize actor."""
    if not all(isinstance(x,str) and x.strip() for x in (tenant,project,delivery,actor,reason)) or len(actor)>200 or len(reason)>1000:
        raise ValueError('scoped operator and reason required')
    with psycopg.connect(dsn,connect_timeout=5) as db:
        row=db.execute('''UPDATE gitlab_native_inbox SET parked_at=NULL,attempts=0,last_error=NULL
            WHERE tenant_id=%s AND project_id=%s AND delivery_id=%s AND parked_at IS NOT NULL
              AND processed_at IS NULL AND migrated_legacy=false AND body_redacted_at IS NULL
            RETURNING delivery_id''',(tenant,project,delivery)).fetchone()
        if not row: return False
        db.execute('''INSERT INTO gitlab_native_requeue_audit (tenant_id,project_id,delivery_id,actor,reason)
                      VALUES (%s,%s,%s,%s,%s)''',(tenant,project,delivery,actor,reason))
        return True


def replay_pending(dsn,tenant,project,process,limit=100,max_attempts=5):
    """Claim each native row with a session lock; commit attempts before work."""
    if not tenant or not project or not 1<=limit<=1000 or max_attempts<1: raise ValueError('invalid scope')
    count=0
    with psycopg.connect(dsn,autocommit=True,connect_timeout=5) as db:
        rows=db.execute('''SELECT delivery_id FROM gitlab_native_inbox WHERE tenant_id=%s AND project_id=%s
            AND processed_at IS NULL AND parked_at IS NULL ORDER BY received_at,delivery_id LIMIT %s''',(tenant,project,limit)).fetchall()
        for (delivery,) in rows:
            lock='gitlab_native|'+tenant+'|'+project+'|'+delivery
            if not db.execute('SELECT pg_try_advisory_lock(hashtextextended(%s,0))',(lock,)).fetchone()[0]: continue
            try:
                with db.transaction():
                    row=db.execute('''SELECT attempts,body FROM gitlab_native_inbox WHERE tenant_id=%s AND project_id=%s AND delivery_id=%s
                        AND processed_at IS NULL AND parked_at IS NULL FOR UPDATE''',(tenant,project,delivery)).fetchone()
                    if row is None: continue
                    if row[0]>=max_attempts:
                        db.execute("UPDATE gitlab_native_inbox SET parked_at=now(),last_error='interrupted' WHERE tenant_id=%s AND project_id=%s AND delivery_id=%s",(tenant,project,delivery))
                        continue
                    db.execute("UPDATE gitlab_native_inbox SET attempts=attempts+1,last_error='interrupted' WHERE tenant_id=%s AND project_id=%s AND delivery_id=%s",(tenant,project,delivery))
                    body=bytes(row[1])
                try:
                    result=process(db,[tenant,project],'gitlab_native',body)
                    if not isinstance(result,dict) or result.get('result') != 'processed':
                        raise ValueError('native processor did not complete')
                    db.execute('UPDATE gitlab_native_inbox SET processed_at=now(),last_error=NULL WHERE tenant_id=%s AND project_id=%s AND delivery_id=%s',(tenant,project,delivery))
                    count+=1
                except Exception as exc:
                    db.execute('''UPDATE gitlab_native_inbox SET last_error=%s,parked_at=CASE WHEN attempts >= %s THEN now() ELSE NULL END
                        WHERE tenant_id=%s AND project_id=%s AND delivery_id=%s''',(type(exc).__name__,max_attempts,tenant,project,delivery))
            finally:
                db.execute('SELECT pg_advisory_unlock(hashtextextended(%s,0))',(lock,))
    return count
