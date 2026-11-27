"""Review an exact matched GoClaw draft; independent of Buzz identity.

The caller must authenticate an operator. The proposal is evidence, not proof
that a change was applied or deployed. The configured store selects the lab or
production-shaped draft contract; the caller owns the deployment trust boundary.
"""
import hashlib
import hmac
import time
import os

from solution_gate import _event, _lock, _principal


def _current(db, scope, bug, *, lock=False):
    suffix = ' FOR UPDATE OF c,d' if lock else ''
    production=os.environ.get('REGISTRY_GOCLAW_REVIEW_STORE')=='production'
    draft='goclaw_solution_draft' if production else 'goclaw_solution_draft_lab'
    inbox='goclaw_callback_inbox' if production else 'goclaw_callback_inbox_lab'
    return db.execute('''SELECT c.revision,c.solution_sha256,c.state,d.delivery_id,d.solution
        FROM solution_gate_current c JOIN '''+draft+''' d
          ON (d.tenant_id,d.project_id,d.revision,d.solution_sha256)=
             (c.tenant_id,c.project_id,c.revision,c.solution_sha256)
        JOIN '''+inbox+''' i ON (i.tenant_id,i.project_id,i.delivery_id)=(d.tenant_id,d.project_id,d.delivery_id)
        WHERE c.tenant_id=%s AND c.project_id=%s AND c.bug_id=%s AND i.claimed_bug_id=c.bug_id
          AND i.state='matched' AND d.state IN ('proposed','rejected')
        ORDER BY d.created_at DESC LIMIT 1''' + suffix, (*scope,bug)).fetchone()


def _check(row):
    if not row or not isinstance(row['solution'], str): raise ValueError('matched proposal unavailable')
    digest = hashlib.sha256(row['solution'].encode('utf-8')).hexdigest()
    if not hmac.compare_digest(digest, row['solution_sha256']): raise ValueError('proposal content mismatch')
    return row


def read_proposal(registry, bug):
    with registry.connect() as db:
        row = _current(db, (registry.tenant_id,registry.project_id), bug)
        if not row: return None
        row = _check(row)
        events=db.execute('''SELECT action,actor,evidence,occurred_at FROM solution_gate_events
            WHERE tenant_id=%s AND project_id=%s AND bug_id=%s AND revision=%s AND solution_sha256=%s
              AND action IN ('verified','rejected') ORDER BY id''',
            (registry.tenant_id,registry.project_id,bug,row['revision'],row['solution_sha256'])).fetchall()
    result={key:row[key] for key in ('revision','solution_sha256','state','solution')}
    result['reviews']=[{'decision':e['action'],'actor':e['actor'],'reason':e['evidence'].get('summary',''),
                        'occurred_at':e['occurred_at']} for e in events]
    return result


def review(registry, bug, revision, digest, decision, reason, principal):
    _principal(registry, principal)
    if (type(revision) is not int or revision < 1 or decision not in ('verified','rejected')
            or not isinstance(digest,str) or len(digest)!=64
            or not isinstance(reason,str) or not reason.strip() or len(reason)>2000):
        raise ValueError('invalid review')
    with registry.connect() as db:
        scope = _lock(registry, db, bug)
        row = _check(_current(db, scope, bug, lock=True))
        if (row['revision'],row['solution_sha256']) != (revision,digest) or row['state'] != 'proposed':
            raise ValueError('proposal changed or already reviewed')
        db.execute('''UPDATE solution_gate_current SET state=%s,updated_at=%s
            WHERE tenant_id=%s AND project_id=%s AND bug_id=%s''',
            (decision,time.time(),*scope,bug))
        if decision == 'rejected':
            draft='goclaw_solution_draft' if os.environ.get('REGISTRY_GOCLAW_REVIEW_STORE')=='production' else 'goclaw_solution_draft_lab'
            db.execute('UPDATE '+draft+''' SET state='rejected'
                WHERE tenant_id=%s AND project_id=%s AND delivery_id=%s''',(*scope,row['delivery_id']))
        _event(db,scope,bug,revision,digest,decision,principal.actor,
               {'summary':reason.strip(),'delivery_id':str(row['delivery_id'])})
    return decision
