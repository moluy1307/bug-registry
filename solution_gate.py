"""Internal, opt-in solution evidence gate for the Archon adapter.

Callers of propose/verify must already have authenticated and authorized the
principal for this scope. These helpers do not expose an HTTP endpoint and do
not assert that a GoClaw message is trusted. The verified hash identifies the
exact proposal; it does not attest that the change was implemented or deployed.
"""
import json
import hashlib
import hmac
import re
import time
from psycopg.types.json import Jsonb
from security import Principal

SHA256 = re.compile(r'^[0-9a-f]{64}$')


class SolutionUnverified(Exception):
    """The configured policy requires matching verified solution evidence."""


def validated_payload(payload):
    """Hash exactly the UTF-8 solution handed to the client; reject extra instructions."""
    if not isinstance(payload,dict) or set(payload)!={'solution','solution_sha256'}:
        raise SolutionUnverified('exact solution payload required')
    solution,digest=payload['solution'],payload['solution_sha256']
    if not isinstance(solution,str) or not solution.strip() or not isinstance(digest,str) or not SHA256.fullmatch(digest):
        raise SolutionUnverified('invalid solution payload')
    try: encoded=solution.encode('utf-8')
    except UnicodeEncodeError: raise SolutionUnverified('invalid solution encoding') from None
    if len(encoded)>65536 or not hmac.compare_digest(hashlib.sha256(encoded).hexdigest(),digest):
        raise SolutionUnverified('solution does not match verified digest')
    return digest


def _principal(registry, actor):
    if (not isinstance(actor, Principal) or (actor.tenant_id,actor.project_id)!=(registry.tenant_id,registry.project_id)
            or not isinstance(actor.actor,str) or not actor.actor.strip() or len(actor.actor)>200):
        raise ValueError('authenticated scoped actor required')


def _lock(registry,db,bug):
    scope=(registry.tenant_id,registry.project_id)
    row=db.execute('SELECT id,superseded_by FROM bugs WHERE tenant_id=%s AND project_id=%s AND id=%s FOR UPDATE',(*scope,bug)).fetchone()
    if not row or row['superseded_by'] is not None:
        raise ValueError('bug unavailable')
    return scope


def _event(db,scope,bug,revision,digest,action,actor,evidence):
    db.execute('''INSERT INTO solution_gate_events
        (tenant_id,project_id,bug_id,revision,solution_sha256,action,actor,evidence,occurred_at)
        VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)''',(*scope,bug,revision,digest,action,actor,Jsonb(evidence),time.time()))


def propose(registry,bug,digest,actor):
    _principal(registry,actor)
    if not isinstance(digest,str) or not SHA256.fullmatch(digest): raise ValueError('invalid proposal digest')
    with registry.connect() as db:
        scope=_lock(registry,db,bug)
        current=db.execute('SELECT revision,solution_sha256 FROM solution_gate_current WHERE tenant_id=%s AND project_id=%s AND bug_id=%s',(*scope,bug)).fetchone()
        if current and current['solution_sha256']==digest: return current['revision']
        revision=current['revision']+1 if current else 1
        db.execute('''INSERT INTO solution_gate_current (tenant_id,project_id,bug_id,revision,solution_sha256,state,updated_at)
            VALUES (%s,%s,%s,%s,%s,'proposed',%s) ON CONFLICT (tenant_id,project_id,bug_id)
            DO UPDATE SET revision=excluded.revision,solution_sha256=excluded.solution_sha256,state='proposed',updated_at=excluded.updated_at''',
            (*scope,bug,revision,digest,time.time()))
        _event(db,scope,bug,revision,digest,'proposed',actor.actor,{})
        return revision


def verify(registry,bug,digest,revision,evidence,actor):
    _principal(registry,actor)
    if (not isinstance(digest,str) or not SHA256.fullmatch(digest) or type(revision) is not int or revision<1
            or not isinstance(evidence,dict) or set(evidence)-{'summary','reference'}
            or not isinstance(evidence.get('summary'),str) or not evidence['summary'].strip()
            or len(evidence['summary'])>2000 or ('reference' in evidence and
              (not isinstance(evidence['reference'],str) or len(evidence['reference'])>1000))
            or len(json.dumps(evidence,ensure_ascii=False).encode())>4096):
        raise ValueError('bounded verification evidence required')
    with registry.connect() as db:
        scope=_lock(registry,db,bug)
        current=db.execute('SELECT revision,solution_sha256,state FROM solution_gate_current WHERE tenant_id=%s AND project_id=%s AND bug_id=%s',(*scope,bug)).fetchone()
        if not current or (current['revision'],current['solution_sha256']) != (revision,digest):
            raise ValueError('proposal changed')
        if current['state']=='verified': return revision
        if current['state']!='proposed': raise ValueError('proposal is not awaiting review')
        db.execute("UPDATE solution_gate_current SET state='verified',updated_at=%s WHERE tenant_id=%s AND project_id=%s AND bug_id=%s",(time.time(),*scope,bug))
        _event(db,scope,bug,revision,digest,'verified',actor.actor,evidence)
        return revision


def check_locked(db,scope,bug,digest):
    """Called only while the caller holds the scoped bug row lock."""
    if not isinstance(digest,str) or not SHA256.fullmatch(digest): raise SolutionUnverified('verified solution digest required')
    bug_row=db.execute('SELECT superseded_by FROM bugs WHERE tenant_id=%s AND project_id=%s AND id=%s',(*scope,bug)).fetchone()
    if not bug_row or bug_row['superseded_by'] is not None: raise SolutionUnverified('bug was superseded')
    row=db.execute('SELECT revision,solution_sha256,state FROM solution_gate_current WHERE tenant_id=%s AND project_id=%s AND bug_id=%s',(*scope,bug)).fetchone()
    if not row or row['state']!='verified' or row['solution_sha256']!=digest:
        raise SolutionUnverified('current solution is not verified')
    return row['revision']
