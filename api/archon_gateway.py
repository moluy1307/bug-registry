"""Scoped production delivery primitive; HTTP must authenticate and pin caller/scope.

Consume before network I/O. An unknown result stays held permanently pending
reconciliation; network isolation remains a deployment responsibility.
"""
import os
import uuid
from registry import lock_issue_evidence_scope, issue_link_review_required
from api.issue_dispatch_claim import _verified_solution

def consume(registry,claim_id,run_id):
    if os.environ.get('REGISTRY_GOCLAW_REVIEW_STORE') != 'production':
        raise ValueError('production review store required')
    claim_id,run_id=(str(uuid.UUID(str(v))) for v in (claim_id,run_id))
    scope=(registry.tenant_id,registry.project_id)
    with registry.connect() as db:
        lock_issue_evidence_scope(db,*scope)
        item=db.execute('''SELECT bug_id FROM issue_dispatch_claims WHERE tenant_id=%s AND project_id=%s
          AND claim_id=%s AND delivery_id=%s''',(*scope,claim_id,run_id)).fetchone()
        if not item:return None
        bug=item['bug_id']
        bug_row=db.execute('SELECT superseded_by FROM bugs WHERE tenant_id=%s AND project_id=%s AND id=%s FOR UPDATE',(*scope,bug)).fetchone()
        # A claim may have been authorized before the bug was merged into a
        # different canonical bug. Never dispatch against that stale claim.
        if not bug_row or bug_row['superseded_by'] is not None:return None
        row=db.execute('''SELECT run_state,start_authorized_at,solution_revision,solution_sha256,gitlab_project_id,issue_iid
          FROM issue_dispatch_claims WHERE tenant_id=%s AND project_id=%s AND claim_id=%s AND delivery_id=%s FOR UPDATE''',
          (*scope,claim_id,run_id)).fetchone()
        if not row or row['run_state']!='unknown' or row['start_authorized_at'] is None:return None
        # Authorization and delivery are separate transactions. A webhook can
        # close/rebind the issue or open an MR between them; cooperating writers
        # hold the same scope lock, so recheck before consuming the one-shot.
        links=db.execute('''SELECT status_canonical(tenant_id,project_id,bug_id) AS bug,state
          FROM gitlab_issue_links WHERE (tenant_id,project_id,gitlab_project_id,issue_iid)=(%s,%s,%s,%s)''',
          (*scope,row['gitlab_project_id'],row['issue_iid'])).fetchall()
        if not links or any(str(link['bug'])!=str(bug) or link['state']!='opened' for link in links):return None
        if issue_link_review_required(db,*scope,bug):return None
        if db.execute('''SELECT 1 FROM bug_merge_requests l JOIN merge_requests m
          USING (tenant_id,project_id,gitlab_project_id,mr_id)
          WHERE (l.tenant_id,l.project_id,l.bug_id)=(%s,%s,%s)
          AND l.superseded_by_mr_id IS NULL AND m.state IN ('open','opened') LIMIT 1''',(*scope,bug)).fetchone():return None
        if db.execute('''SELECT 1 FROM archon_runs WHERE (tenant_id,project_id,bug_id)=(%s,%s,%s)
          AND state IN ('queued','running','start_unknown') AND dispatch_key<>%s LIMIT 1''',
          (*scope,bug,'issue-claim:'+claim_id)).fetchone():return None
        solution=_verified_solution(db,scope,bug)
        if not solution or (solution['revision'],solution['solution_sha256'])!=(row['solution_revision'],row['solution_sha256']):return None
        claimed=db.execute('''INSERT INTO archon_gateway_delivery (tenant_id,project_id,claim_id,run_id,solution_sha256)
          VALUES (%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING RETURNING 1''',
          (*scope,claim_id,run_id,solution['solution_sha256'])).fetchone()
        return solution['solution'] if claimed else None
