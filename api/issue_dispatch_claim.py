"""Issue-scoped fail-closed gate. A claim never expires or automatically retries.

This initial gate has no settlement/recovery worker and must stay opt-in in lab.
"""
import os,uuid,time
from registry import lock_issue_evidence_scope,issue_link_review_required
from security import Principal

def _review_store():
    """Use production by default; lab requires an explicitly isolated profile."""
    value=os.environ.get('REGISTRY_GOCLAW_REVIEW_STORE','production')
    if value=='lab' and os.environ.get('REGISTRY_MIGRATION_PROFILE')!='all':
        return 'invalid'
    return value if value in ('lab','production') else 'invalid'

def _handoff_mode():
    if os.environ.get('REGISTRY_SOLUTION_GATE') != 'required': return False
    if _review_store() == 'production':
        return (os.environ.get('REGISTRY_SOLUTION_HANDOFF') == 'enabled' and
                os.environ.get('REGISTRY_SOLUTION_GATEWAY') == 'enabled')
    return _review_store() == 'lab' and os.environ.get('REGISTRY_SOLUTION_HANDOFF_LAB') == 'enabled'

def _verified_solution(db,scope,bug):
    import hashlib,hmac
    production=_review_store()=='production'
    draft='goclaw_solution_draft' if production else 'goclaw_solution_draft_lab'
    inbox='goclaw_callback_inbox' if production else 'goclaw_callback_inbox_lab'
    row=db.execute('''SELECT c.revision,c.solution_sha256,d.solution FROM solution_gate_current c
      JOIN '''+draft+''' d ON (d.tenant_id,d.project_id,d.solution_sha256,d.revision)=(c.tenant_id,c.project_id,c.solution_sha256,c.revision)
      JOIN '''+inbox+''' i ON (i.tenant_id,i.project_id,i.delivery_id)=(d.tenant_id,d.project_id,d.delivery_id)
      WHERE c.tenant_id=%s AND c.project_id=%s AND c.bug_id=%s AND c.state='verified'
      AND d.state='proposed' AND i.state='matched' AND i.claimed_bug_id=c.bug_id ORDER BY d.created_at DESC LIMIT 1''',(*scope,bug)).fetchone()
    if not row or not hmac.compare_digest(hashlib.sha256(row['solution'].encode('utf-8')).hexdigest(),row['solution_sha256']):return None
    return row

def claim(registry,gitlab_project,iid,delivery,*,issue_reader=None,require_readback=False):
    # n8n sends an issue reference, not the reviewed solution bytes. Until the
    # actual Archon request is bound to those bytes, required mode must hold.
    if _review_store() != 'lab' and not _handoff_mode():
        return {'action':'unknown','reason':'solution_handoff_unavailable'}
    if os.environ.get('REGISTRY_SOLUTION_GATE','disabled') != 'disabled' and not _handoff_mode():
        return {'action':'unknown','reason':'solution_handoff_unavailable'}
    if _handoff_mode() and not require_readback:return {'action':'unknown','reason':'issue_readback_required'}
    if not all(isinstance(x,str) and x.isascii() and x.isdecimal() and 0<int(x)<=2147483647 for x in (gitlab_project,iid)):
        raise ValueError('invalid issue identity')
    try:
        if not isinstance(delivery,str) or str(uuid.UUID(delivery))!=delivery:raise ValueError('invalid run ID')
    except (ValueError,TypeError,AttributeError):raise ValueError('canonical run UUID required') from None
    scope=(registry.tenant_id,registry.project_id)
    with registry.connect() as db:
        lock_issue_evidence_scope(db,*scope)
        read_started=None
        if require_readback:
            if issue_reader is None:return {'action':'unknown','reason':'issue_readback_unavailable'}
            read_started=time.monotonic()
            try:
                observed=issue_reader.issue(gitlab_project,iid)
                if (not isinstance(observed,dict) or type(observed.get('project_id')) is not int or
                    type(observed.get('iid')) is not int or str(observed['project_id'])!=gitlab_project or
                    str(observed['iid'])!=iid or observed.get('state') not in ('opened','closed')):
                    return {'action':'unknown','reason':'issue_readback_mismatch'}
                if observed['state']!='opened':return {'action':'hold','reason':'issue_not_open'}
            except Exception:return {'action':'unknown','reason':'issue_readback_unavailable'}
        # An unaudited association cannot authorize a start, but a conflicting
        # one is still evidence that the mapping needs review. Ignoring it
        # would let the first audited association silently pick one of two bugs.
        raw=db.execute('''SELECT status_canonical(tenant_id,project_id,bug_id) AS bug,state
          FROM gitlab_issue_links WHERE (tenant_id,project_id,gitlab_project_id,issue_iid)=(%s,%s,%s,%s)''',
          (*scope,gitlab_project,iid)).fetchall()
        if not raw or any(row['bug'] is None for row in raw) or len({str(row['bug']) for row in raw})!=1:
            return {'action':'unknown','reason':'issue_mapping_ambiguous'}
        # State evidence is conservative: conflicting, closed or unknown rows
        # never authorize a new run. n8n's prior read is not an atomic guarantee.
        if any(row['state']!='opened' for row in raw):
            return {'action':'hold','reason':'issue_not_open'}
        links=db.execute('''SELECT DISTINCT status_canonical(l.tenant_id,l.project_id,l.bug_id) AS bug
          FROM trusted_gitlab_issue_links l WHERE (l.tenant_id,l.project_id,l.gitlab_project_id,l.issue_iid)=(%s,%s,%s,%s)
          AND EXISTS (SELECT 1 FROM gitlab_issue_link_audit a WHERE
            (a.tenant_id,a.project_id,a.gitlab_project_id,a.issue_iid,a.bug_id)=
            (l.tenant_id,l.project_id,l.gitlab_project_id,l.issue_iid,l.bug_id))''',(*scope,gitlab_project,iid)).fetchall()
        if len(links)!=1 or links[0]['bug'] is None:return {'action':'unknown','reason':'issue_mapping_unavailable'}
        bug=links[0]['bug']
        db.execute('SELECT id FROM bugs WHERE (tenant_id,project_id,id)=(%s,%s,%s) FOR UPDATE',(*scope,bug))
        solution=_verified_solution(db,scope,bug) if _handoff_mode() else None
        if _handoff_mode() and not solution:return {'action':'unknown','reason':'verified_solution_unavailable'}
        if issue_link_review_required(db,*scope,bug):return {'action':'unknown','reason':'issue_evidence_requires_review'}
        if db.execute('''SELECT 1 FROM archon_runs WHERE (tenant_id,project_id,bug_id)=(%s,%s,%s)
            AND state IN ('queued','running','start_unknown') LIMIT 1''',(*scope,bug)).fetchone():
            return {'action':'hold','reason':'active_archon_run'}
        if db.execute('''SELECT 1 FROM bug_merge_requests l JOIN merge_requests m
            USING (tenant_id,project_id,gitlab_project_id,mr_id)
            WHERE (l.tenant_id,l.project_id,l.bug_id)=(%s,%s,%s) AND l.superseded_by_mr_id IS NULL
            AND m.state IN ('open','opened') LIMIT 1''',(*scope,bug)).fetchone():
            return {'action':'hold','reason':'merge_request_open'}
        if read_started is not None and time.monotonic()-read_started>5:
            return {'action':'unknown','reason':'issue_readback_expired'}
        ident=str(uuid.uuid4())
        inserted=db.execute('''INSERT INTO issue_dispatch_claims (tenant_id,project_id,bug_id,claim_id,gitlab_project_id,issue_iid,delivery_id)
          VALUES (%s,%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING RETURNING claim_id''',
          (*scope,bug,ident,gitlab_project,iid,delivery)).fetchone()
        if not inserted:
            existing=db.execute('''SELECT bug_id FROM issue_dispatch_claims
              WHERE tenant_id=%s AND project_id=%s AND delivery_id=%s''',(*scope,delivery)).fetchone()
            if existing and existing['bug_id']!=bug:return {'action':'unknown','reason':'run_identity_conflict'}
            return {'action':'hold','reason':'claim_exists'}
        from adapter_archon import _record
        _record(registry,db,'issue-claim:'+ident,bug,'start_unknown',time.time(),0,run_id=delivery)
        if solution:
            db.execute('UPDATE issue_dispatch_claims SET solution_revision=%s,solution_sha256=%s WHERE claim_id=%s',
                       (solution['revision'],solution['solution_sha256'],ident))
        return {'action':'start','claim_id':ident}

def authorize_start(registry,claim_id,delivery,issue_reader):
    """Consume one authorization after a fresh remote check; never retry an uncertain start."""
    # Recheck policy for claims acquired before the guard was enabled.
    if _review_store() != 'lab' and not _handoff_mode():
        return {'action':'unknown','reason':'solution_handoff_unavailable'}
    if os.environ.get('REGISTRY_SOLUTION_GATE','disabled') != 'disabled' and not _handoff_mode():
        return {'action':'unknown','reason':'solution_handoff_unavailable'}
    try:
        if any(not isinstance(x,str) or str(uuid.UUID(x))!=x for x in (claim_id,delivery)):raise ValueError()
    except (ValueError,TypeError,AttributeError):raise ValueError('canonical UUID required') from None
    scope=(registry.tenant_id,registry.project_id)
    with registry.connect() as db:
        lock_issue_evidence_scope(db,*scope)
        row=db.execute('''SELECT * FROM issue_dispatch_claims WHERE tenant_id=%s AND project_id=%s
          AND claim_id=%s AND delivery_id=%s''',(*scope,claim_id,delivery)).fetchone()
        if not row:return {'action':'unknown','reason':'claim_unavailable'}
        bug=row['bug_id']; project=row['gitlab_project_id']; iid=row['issue_iid']
        db.execute('SELECT id FROM bugs WHERE tenant_id=%s AND project_id=%s AND id=%s FOR UPDATE',(*scope,bug))
        row=db.execute('''SELECT * FROM issue_dispatch_claims WHERE tenant_id=%s AND project_id=%s
          AND claim_id=%s AND delivery_id=%s FOR UPDATE''',(*scope,claim_id,delivery)).fetchone()
        if not row or row['run_state']!='unknown' or row['start_authorized_at'] is not None:
            return {'action':'hold','reason':'authorization_consumed_or_claim_changed'}
        if row.get('solution_revision') is not None and not _handoff_mode():
            return {'action':'unknown','reason':'solution_policy_changed'}
        solution=_verified_solution(db,scope,bug) if _handoff_mode() else None
        if _handoff_mode() and (not solution or row['solution_revision']!=solution['revision'] or row['solution_sha256']!=solution['solution_sha256']):
            return {'action':'unknown','reason':'verified_solution_changed'}
        raw=db.execute('''SELECT status_canonical(tenant_id,project_id,bug_id) AS bug,state FROM gitlab_issue_links
          WHERE (tenant_id,project_id,gitlab_project_id,issue_iid)=(%s,%s,%s,%s)''',(*scope,project,iid)).fetchall()
        if not raw or any(str(x['bug'])!=str(bug) or x['state']!='opened' for x in raw):
            return {'action':'unknown','reason':'issue_mapping_or_state_changed'}
        trusted=db.execute('''SELECT 1 FROM trusted_gitlab_issue_links l JOIN gitlab_issue_link_audit a
          USING (tenant_id,project_id,gitlab_project_id,issue_iid,bug_id)
          WHERE (l.tenant_id,l.project_id,l.gitlab_project_id,l.issue_iid)=(%s,%s,%s,%s)
          AND status_canonical(l.tenant_id,l.project_id,l.bug_id)=%s LIMIT 1''',(*scope,project,iid,bug)).fetchone()
        if not trusted or issue_link_review_required(db,*scope,bug):return {'action':'unknown','reason':'issue_evidence_requires_review'}
        run=db.execute('''SELECT state,run_id FROM archon_runs WHERE tenant_id=%s AND project_id=%s AND bug_id=%s
          AND dispatch_key=%s''',(*scope,bug,'issue-claim:'+claim_id)).fetchone()
        if not run or run['state']!='start_unknown' or run['run_id']!=delivery:
            return {'action':'hold','reason':'run_state_changed'}
        if db.execute('''SELECT 1 FROM archon_runs WHERE (tenant_id,project_id,bug_id)=(%s,%s,%s)
          AND state IN ('queued','running','start_unknown') AND dispatch_key<>%s LIMIT 1''',
          (*scope,bug,'issue-claim:'+claim_id)).fetchone():return {'action':'hold','reason':'active_archon_run'}
        if db.execute('''SELECT 1 FROM bug_merge_requests l JOIN merge_requests m USING (tenant_id,project_id,gitlab_project_id,mr_id)
          WHERE (l.tenant_id,l.project_id,l.bug_id)=(%s,%s,%s) AND l.superseded_by_mr_id IS NULL
          AND m.state IN ('open','opened') LIMIT 1''',(*scope,bug)).fetchone():return {'action':'hold','reason':'merge_request_open'}
        started=time.monotonic()
        try:
            observed=issue_reader.issue(project,iid)
            if (not isinstance(observed,dict) or type(observed.get('project_id')) is not int or
                type(observed.get('iid')) is not int or str(observed['project_id'])!=project or
                str(observed['iid'])!=iid or observed.get('state') not in ('opened','closed')):
                return {'action':'unknown','reason':'issue_readback_mismatch'}
            if observed['state']!='opened':return {'action':'hold','reason':'issue_not_open'}
        except Exception:return {'action':'unknown','reason':'issue_readback_unavailable'}
        if time.monotonic()-started>5:return {'action':'unknown','reason':'issue_readback_expired'}
        db.execute('''UPDATE issue_dispatch_claims SET start_authorized_at=now() WHERE tenant_id=%s AND project_id=%s
          AND claim_id=%s''',(*scope,claim_id))
        if solution:
            from solution_gate import _event
            _event(db,scope,bug,solution['revision'],solution['solution_sha256'],'dispatch','registry-lab-handoff',{'claim_id':claim_id})
            if (os.environ.get('REGISTRY_SOLUTION_GATEWAY')=='enabled' or
                os.environ.get('REGISTRY_SOLUTION_GATEWAY_LAB')=='enabled'):
                return {'action':'start'}
            return {'action':'start','solution':solution['solution'],'solution_sha256':solution['solution_sha256']}
        return {'action':'start'}

def reconcile(registry,claim_id,client):
    """Read a configured Archon client; absence or mismatched identity proves nothing.

    Does not release claims. Client must independently authenticate Archon and
    return {'run_id': UUID, 'status': queued|running|done|failed}.
    """
    scope=(registry.tenant_id,registry.project_id)
    with registry.connect() as db:
        row=db.execute('''SELECT delivery_id,run_state,bug_id FROM issue_dispatch_claims
          WHERE tenant_id=%s AND project_id=%s AND claim_id=%s''',(*scope,claim_id)).fetchone()
    if not row:raise ValueError('unknown claim')
    try:
        run_id=str(uuid.UUID(row['delivery_id']))
        observed=client.find(run_id)
        if not isinstance(observed,dict) or observed.get('run_id')!=run_id or observed.get('status') not in ('queued','running','done','failed'):
            return row['run_state']
    except Exception:return row['run_state']
    state=observed['status']
    with registry.connect() as db:
        db.execute('SELECT id FROM bugs WHERE tenant_id=%s AND project_id=%s AND id=%s FOR UPDATE',(*scope,row['bug_id']))
        current=db.execute('''SELECT run_state FROM issue_dispatch_claims WHERE tenant_id=%s AND project_id=%s AND claim_id=%s FOR UPDATE''',(*scope,claim_id)).fetchone()
        previous=current['run_state']
        if previous in ('done','failed'):
            if previous==state:
                db.execute('''UPDATE issue_dispatch_claims SET run_observed_at=now()
                  WHERE tenant_id=%s AND project_id=%s AND claim_id=%s''',(*scope,claim_id))
                db.execute('''UPDATE archon_runs SET reconciled_at=%s WHERE tenant_id=%s AND project_id=%s
                  AND dispatch_key=%s AND run_id=%s AND state=%s''',
                  (time.time(),*scope,'issue-claim:'+str(claim_id),run_id,state))
            return previous
        if previous=='running' and state=='queued':return previous
        db.execute('''UPDATE issue_dispatch_claims SET run_state=%s,run_observed_at=now()
          WHERE tenant_id=%s AND project_id=%s AND claim_id=%s''',(state,*scope,claim_id))
        from adapter_archon import _record
        _record(registry,db,'issue-claim:'+str(claim_id),row['bug_id'],state,time.time(),0,run_id=run_id,
                failure_kind='error' if state=='failed' else None,reconciled=True)
    return state

def sync_observed_runs(registry):
    """Copy verified run observations to claims; never release or start work."""
    with registry.connect() as db:
        rows=db.execute('''UPDATE issue_dispatch_claims c SET run_state=r.state,run_observed_at=to_timestamp(r.reconciled_at)
          FROM archon_runs r WHERE (r.tenant_id,r.project_id,r.bug_id)=(c.tenant_id,c.project_id,c.bug_id)
            AND r.dispatch_key='issue-claim:'||c.claim_id::text AND r.run_id=c.delivery_id
            AND r.reconciled_at IS NOT NULL AND r.state IN ('queued','running','done','failed')
            AND c.tenant_id=%s AND c.project_id=%s
            AND (c.run_observed_at IS NULL OR c.run_observed_at<to_timestamp(r.reconciled_at))
            AND c.run_state NOT IN ('done','failed')
            AND NOT (c.run_state='running' AND r.state='queued') RETURNING c.claim_id''',
            (registry.tenant_id,registry.project_id)).fetchall()
        return len(rows)

def release_failed(registry,claim_id,actor,reason,*,expected_bug=None,channel=None):
    """Release only a terminal, independently observed failed run; retain audit.

    Caller MUST authenticate and authorize the scoped operator. This function
    does not offer a browser or service endpoint and cannot authorize itself.
    Unknown, running, completed, or unobserved runs are never releasable.
    """
    scope=(registry.tenant_id,registry.project_id)
    if (not isinstance(actor,Principal) or (actor.tenant_id,actor.project_id)!=scope or
        not isinstance(actor.actor,str) or not actor.actor.strip() or len(actor.actor)>200 or
        not isinstance(reason,str) or not reason.strip() or len(reason)>1000):
        raise ValueError('scoped operator and bounded reason required')
    try:claim_id=str(uuid.UUID(str(claim_id)))
    except (ValueError,TypeError,AttributeError):raise ValueError('invalid claim') from None
    with registry.connect() as db:
        lock_issue_evidence_scope(db,*scope)
        row=db.execute('''SELECT bug_id,delivery_id FROM issue_dispatch_claims
          WHERE tenant_id=%s AND project_id=%s AND claim_id=%s''',(*scope,claim_id)).fetchone()
        if not row:raise ValueError('claim unavailable')
        db.execute('SELECT id FROM bugs WHERE tenant_id=%s AND project_id=%s AND id=%s FOR UPDATE',(*scope,row['bug_id']))
        current=db.execute('''SELECT bug_id,delivery_id,run_state,run_observed_at FROM issue_dispatch_claims
          WHERE tenant_id=%s AND project_id=%s AND claim_id=%s FOR UPDATE''',(*scope,claim_id)).fetchone()
        if not current:raise ValueError('claim unavailable')
        if expected_bug is not None:
            if not channel or str(current['bug_id'])!=str(expected_bug):raise ValueError('claim scope mismatch')
            visible=db.execute('''SELECT 1 FROM message_bindings m WHERE m.tenant_id=%s AND m.project_id=%s
              AND m.channel_id=%s AND status_canonical(m.tenant_id,m.project_id,m.bug_id)=
                  status_canonical(%s,%s,%s::uuid) LIMIT 1''',(*scope,channel,*scope,expected_bug)).fetchone()
            if not visible:raise ValueError('claim scope mismatch')
        if not current or current['run_state']!='failed' or current['run_observed_at'] is None:
            raise ValueError('claim requires verified failed run')
        run=db.execute('''SELECT state,run_id,reconciled_at FROM archon_runs WHERE tenant_id=%s AND project_id=%s
          AND bug_id=%s AND dispatch_key=%s FOR UPDATE''',(*scope,current['bug_id'],'issue-claim:'+claim_id)).fetchone()
        if not run or run['state']!='failed' or run['run_id']!=current['delivery_id'] or run['reconciled_at'] is None:
            raise ValueError('matching reconciled failure required')
        # A cached terminal result is not a current authorization to retry.
        # Require an authenticated recent read-back, without trusting a browser timestamp.
        if not 0 <= time.time()-float(run['reconciled_at']) <= 300:
            raise ValueError('failed run observation is stale')
        if issue_link_review_required(db,*scope,current['bug_id']):raise ValueError('issue evidence requires review')
        if db.execute('''SELECT 1 FROM bug_merge_requests l JOIN merge_requests m USING (tenant_id,project_id,gitlab_project_id,mr_id)
          WHERE (l.tenant_id,l.project_id,l.bug_id)=(%s,%s,%s) AND l.superseded_by_mr_id IS NULL
          AND m.state IN ('open','opened') LIMIT 1''',(*scope,current['bug_id'])).fetchone():
            raise ValueError('open merge request requires review')
        db.execute('''INSERT INTO issue_claim_release_audit
          (tenant_id,project_id,bug_id,claim_id,run_id,actor,reason,run_state)
          VALUES (%s,%s,%s,%s,%s,%s,%s,'failed')''',(*scope,current['bug_id'],claim_id,current['delivery_id'],actor.actor,reason))
        db.execute('DELETE FROM issue_dispatch_claims WHERE tenant_id=%s AND project_id=%s AND claim_id=%s',(*scope,claim_id))
