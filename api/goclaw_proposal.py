"""Move a matched callback's exact draft to an unverified proposal."""
import time
from solution_gate import _event

def propose_matched(registry,delivery,*,production=False):
    scope=(registry.tenant_id,registry.project_id)
    draft='goclaw_solution_draft' if production else 'goclaw_solution_draft_lab'
    inbox='goclaw_callback_inbox' if production else 'goclaw_callback_inbox_lab'
    with registry.connect() as db:
        row=db.execute('''SELECT d.solution_sha256,d.state,i.claimed_bug_id,i.state AS inbox_state
          FROM '''+draft+' d JOIN '+inbox+''' i USING (tenant_id,project_id,delivery_id)
          WHERE d.tenant_id=%s AND d.project_id=%s AND d.delivery_id=%s''',(*scope,delivery)).fetchone()
        if not row or row['inbox_state']!='matched':raise ValueError('matched callback required')
        if row['state']=='proposed':return 'proposed'
        if row['state']!='pending':raise ValueError('draft unavailable')
        bug=row['claimed_bug_id'];digest=row['solution_sha256']
        bugrow=db.execute('SELECT superseded_by FROM bugs WHERE tenant_id=%s AND project_id=%s AND id=%s FOR UPDATE',(*scope,bug)).fetchone()
        if not bugrow or bugrow['superseded_by'] is not None:raise ValueError('canonical bug unavailable')
        # Match review's lock order (bug, then draft) to avoid deadlocks.
        row=db.execute('''SELECT d.solution_sha256,d.state,i.claimed_bug_id,i.state AS inbox_state
          FROM '''+draft+' d JOIN '+inbox+''' i USING (tenant_id,project_id,delivery_id)
          WHERE d.tenant_id=%s AND d.project_id=%s AND d.delivery_id=%s FOR UPDATE OF d''',(*scope,delivery)).fetchone()
        if not row or row['inbox_state']!='matched' or row['claimed_bug_id']!=bug:raise ValueError('matched callback changed')
        if row['state']=='proposed':return 'proposed'
        if row['state']!='pending':raise ValueError('draft unavailable')
        digest=row['solution_sha256']
        current=db.execute('SELECT revision,solution_sha256,state FROM solution_gate_current WHERE tenant_id=%s AND project_id=%s AND bug_id=%s',(*scope,bug)).fetchone()
        if current and current['state']=='rejected':
            if current['solution_sha256']==digest:raise ValueError('rejected proposal cannot be resubmitted unchanged')
        elif current and current['solution_sha256']!=digest:
            raise ValueError('existing proposal requires review before replacement')
        if current and current['state']!='rejected':revision=current['revision']
        else:
            revision=current['revision']+1 if current else 1
            db.execute('''INSERT INTO solution_gate_current (tenant_id,project_id,bug_id,revision,solution_sha256,state,updated_at)
              VALUES (%s,%s,%s,%s,%s,'proposed',%s) ON CONFLICT (tenant_id,project_id,bug_id)
              DO UPDATE SET revision=excluded.revision,solution_sha256=excluded.solution_sha256,state='proposed',updated_at=excluded.updated_at''',
              (*scope,bug,revision,digest,time.time()))
            _event(db,scope,bug,revision,digest,'proposed','goclaw' if production else 'goclaw-lab',{'delivery_id':str(delivery),'unverified':True})
        db.execute('UPDATE '+draft+''' SET state='proposed',revision=%s
          WHERE tenant_id=%s AND project_id=%s AND delivery_id=%s''',(revision,*scope,delivery))
        return 'proposed'

def process_pending(registry,limit=20,*,production=False):
    """Process eligible matched drafts; conflicting drafts remain pending for review.

    Filter known conflicts before LIMIT so an old unresolved proposal cannot
    indefinitely starve unrelated bugs queued behind it.
    """
    if type(limit) is not int or not 1 <= limit <= 1000:
        raise ValueError('invalid proposal batch size')
    scope=(registry.tenant_id,registry.project_id)
    with registry.connect() as db:
        draft='goclaw_solution_draft' if production else 'goclaw_solution_draft_lab'
        inbox='goclaw_callback_inbox' if production else 'goclaw_callback_inbox_lab'
        rows=db.execute('SELECT d.delivery_id FROM '+draft+' d JOIN '+inbox+''' i USING (tenant_id,project_id,delivery_id)
          JOIN bugs b ON (b.tenant_id,b.project_id,b.id)=(i.tenant_id,i.project_id,i.claimed_bug_id)
          LEFT JOIN solution_gate_current c ON (c.tenant_id,c.project_id,c.bug_id)=
            (i.tenant_id,i.project_id,i.claimed_bug_id)
          WHERE d.tenant_id=%s AND d.project_id=%s AND d.state='pending' AND i.state='matched'
            AND b.superseded_by IS NULL
            AND (c.bug_id IS NULL OR (c.state='rejected' AND c.solution_sha256<>d.solution_sha256)
                 OR (c.state<>'rejected' AND c.solution_sha256=d.solution_sha256))
          ORDER BY d.created_at,d.delivery_id LIMIT %s''',(*scope,limit)).fetchall()
    done=0
    for row in rows:
        try:propose_matched(registry,row['delivery_id'],production=production);done+=1
        except ValueError:pass
    return done
