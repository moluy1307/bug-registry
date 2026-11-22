"""Scoped canonical bugs and explicitly reviewed duplicate candidates."""
import datetime
import time
import uuid
from security import Principal
from deploy_link import DEPLOYMENT_EVENT_STATES, event_state
from containment import Containment, metrics_text
import dbpool
from psycopg.types.json import Jsonb
import psycopg
from psycopg.rows import dict_row

# Merge requests named after their commit stand for a fix given as a code_change axis observation
# with only a commit, without a GitLab MR id.
AXIS_MR_PREFIX = 'commit:'

class OccurrenceRejected(ValueError):
    """A bounded, expected occurrence validation failure."""

class Registry:
    def __init__(self, dsn, tenant_id, project_id, compare=None, check_method='', inline_containment=True, **containment_options):
        """compare(checked_commit, deployed_commit) -> bool, raising when it cannot answer, decides
        whether a deployed commit contains a merge or revert commit. Without it every needed fact
        stays unknown and so does every deployment row that depends on one.

        With inline_containment (the default) each call that queues containment work also runs it
        before returning, so callers see derived rows at once. A service sets it False and runs
        `python containment.py` per tenant/project instead.
        """
        if not tenant_id or not project_id: raise ValueError('scope required')
        if compare is not None and not check_method: raise ValueError('check method required with a compare client')
        self.dsn,self.tenant_id,self.project_id = dsn,tenant_id,project_id
        self.compare,self.check_method = compare,(check_method if compare is not None else 'none')
        self.inline=inline_containment
        self.containment=Containment(dsn,tenant_id,project_id,compare,check_method,**containment_options)
        self.containment.axis_writer=self._axis
        self.containment.after_write=self._late_regressions
    def connect(self): return dbpool.connect(self.dsn)
    def _drain(self):
        return self.containment.drain() if self.inline else 0
    def occurrence(self, source, key, signature, observed_at=None, environment='', group_key=None):
        """Store one occurrence idempotently by (source, key) and list its duplicate candidates.

        A new occurrence gets a new bug and candidates, never a merge: prior bugs with the same
        normalized signature, and prior bugs whose occurrences share group_key (an external
        tracker's grouping, such as a GlitchTip issue). Confirming a candidate is a human decision.
        """
        if not source or not key or not signature or not isinstance(environment,str): raise OccurrenceRejected('missing fields')
        if group_key is not None and (not isinstance(group_key,str) or not group_key): raise OccurrenceRejected('invalid group key')
        observed_at=time.time() if observed_at is None else float(observed_at)
        if observed_at > time.time()+300: raise OccurrenceRejected('future occurrence')
        scope=(self.tenant_id,self.project_id)
        with self.connect() as db:
            db.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,0))', ('|'.join((*scope,source,key)),))
            existing=db.execute('SELECT id,bug_id,signature,environment,observed_at,group_key FROM occurrences WHERE tenant_id=%s AND project_id=%s AND source=%s AND occurrence_key=%s',(*scope,source,key)).fetchone()
            if existing:
                if existing['signature'] != signature or existing['environment'] != environment or existing['group_key'] != group_key: raise OccurrenceRejected('occurrence changed')
                oid=existing['id']; bid=existing['bug_id']; observed_at=existing['observed_at']
            else:
                bid=uuid.uuid4(); oid=uuid.uuid4()
                # Serialize first occurrences of one signature so concurrent ones see each other's bug.
                # Lock order is always key, then signature, so this cannot deadlock.
                db.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,0))', ('|'.join(('signature',*scope,signature)),))
                prior=db.execute('SELECT id FROM bugs WHERE tenant_id=%s AND project_id=%s AND signature=%s AND superseded_by IS NULL ORDER BY created_at DESC, id LIMIT 5',(*scope,signature)).fetchall()
                db.execute('INSERT INTO bugs (tenant_id,project_id,id,signature) VALUES (%s,%s,%s,%s)',(*scope,bid,signature))
                grouped=[]
                if group_key is not None:
                    db.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,0))', ('|'.join(('group',*scope,group_key)),))
                    grouped=db.execute('''SELECT DISTINCT b.id,b.created_at FROM occurrences o JOIN bugs b ON b.tenant_id=o.tenant_id AND b.project_id=o.project_id AND b.id=o.bug_id
                        WHERE o.tenant_id=%s AND o.project_id=%s AND o.group_key=%s AND b.superseded_by IS NULL ORDER BY b.created_at DESC, b.id LIMIT 5''',(*scope,group_key)).fetchall()
                db.execute('INSERT INTO occurrences (tenant_id,project_id,id,bug_id,source,occurrence_key,signature,observed_at,environment,group_key) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)',(*scope,oid,bid,source,key,signature,observed_at,environment,group_key))
                for candidate in prior:
                    db.execute('INSERT INTO candidates (tenant_id,project_id,occurrence_id,bug_id,score,reason) VALUES (%s,%s,%s,%s,%s,%s)',(*scope,oid,candidate['id'],0.8,'exact normalized signature; root cause unconfirmed'))
                for candidate in grouped:
                    # Same bug by signature and by grouping: one candidate that names both reasons.
                    db.execute('''INSERT INTO candidates (tenant_id,project_id,occurrence_id,bug_id,score,reason) VALUES (%s,%s,%s,%s,%s,%s)
                        ON CONFLICT (tenant_id,project_id,occurrence_id,bug_id) DO UPDATE SET reason=candidates.reason||'; '||excluded.reason''',
                        (*scope,oid,candidate['id'],0.6,'grouped by %s; grouping is evidence, not confirmation' % source))
            candidates=db.execute('SELECT bug_id,score,reason,decision FROM candidates WHERE tenant_id=%s AND project_id=%s AND occurrence_id=%s ORDER BY bug_id',(*scope,oid)).fetchall()
            # A deployment recheck holds the bug row FOR UPDATE while it writes bug_deployments and
            # flags late regressions. Sharing the row lock here serializes with it, so either this
            # read sees the new deploy state or the recheck sees this occurrence.
            _lock_bugs(db,scope,[c['bug_id'] for c in candidates],'SHARE')
            for c in candidates:
                delta=self._regression_delta(db,c['bug_id'],observed_at,environment)
                c['candidate_regression']=delta is not None
                if delta is not None and not existing:
                    db.execute("INSERT INTO axis_events (tenant_id,project_id,bug_id,axis,environment,state,source,observed_at,received_at,sequence,details,outcome,delta_s) VALUES (%s,%s,%s,'verification','','suspected_regression','occurrence',%s,%s,0,%s,'candidate',%s)",(*scope,c['bug_id'],observed_at,time.time(),Jsonb({'occurrence_id':str(oid)}),delta))
                c['bug_id']=str(c['bug_id'])
            return {'occurrence_id':str(oid),'bug_id':str(bid),'candidates':candidates}
    def decide(self, occurrence_id, bug_id, decision, evidence, principal, expected_occurrence_bug=None):
        with self.connect() as db:
            self._decide(db,occurrence_id,bug_id,decision,evidence,principal,expected_occurrence_bug)
    def _decide(self, db, occurrence_id, bug_id, decision, evidence, principal, expected_occurrence_bug=None):
        """decide() inside the caller's transaction, so an idempotency record commits with it."""
        if (decision not in ('confirm','reject') or not isinstance(evidence,dict)
                or not isinstance(evidence.get('reason'),str) or not evidence['reason'].strip()
                or not isinstance(principal,Principal) or not principal.actor
                or (principal.tenant_id,principal.project_id)!=(self.tenant_id,self.project_id)):
            raise ValueError('scoped principal and structured evidence required')
        scope=(self.tenant_id,self.project_id)
        occurrence=db.execute('SELECT bug_id,observed_at,environment FROM occurrences WHERE tenant_id=%s AND project_id=%s AND id=%s FOR UPDATE',(*scope,occurrence_id)).fetchone()
        if not occurrence or (expected_occurrence_bug is not None and occurrence['bug_id'] != expected_occurrence_bug): raise ValueError('occurrence unavailable')
        if db.execute("SELECT 1 FROM candidates WHERE tenant_id=%s AND project_id=%s AND occurrence_id=%s AND decision='confirm'",(*scope,occurrence_id)).fetchone():
            raise ValueError('occurrence already confirmed')
        # Both bugs change below; lock them in id order, the same order occurrence() uses.
        _lock_bugs(db,scope,[bug_id,occurrence['bug_id']],'UPDATE')
        target=db.execute('SELECT superseded_by FROM bugs WHERE tenant_id=%s AND project_id=%s AND id=%s',(*scope,bug_id)).fetchone()
        if not target or (decision == 'confirm' and target['superseded_by'] is not None): raise ValueError('target is not canonical')
        row=db.execute("UPDATE candidates SET decision=%s,evidence=%s,actor=%s WHERE tenant_id=%s AND project_id=%s AND occurrence_id=%s AND bug_id=%s AND decision IS NULL RETURNING bug_id", (decision,Jsonb(evidence),principal.actor,*scope,occurrence_id,bug_id)).fetchone()
        if not row: raise ValueError('candidate unavailable')
        if decision == 'confirm':
            db.execute('UPDATE occurrences SET bug_id=%s WHERE tenant_id=%s AND project_id=%s AND id=%s',(bug_id,*scope,occurrence_id))
            db.execute("UPDATE candidates SET decision='superseded' WHERE tenant_id=%s AND project_id=%s AND occurrence_id=%s AND decision IS NULL",(*scope,occurrence_id))
            db.execute('UPDATE bugs SET superseded_by=%s WHERE tenant_id=%s AND project_id=%s AND id=%s AND NOT EXISTS (SELECT 1 FROM occurrences WHERE tenant_id=%s AND project_id=%s AND bug_id=%s)',(bug_id,*scope,occurrence['bug_id'],*scope,occurrence['bug_id']))
            self._confirmed_regression(db,bug_id,occurrence_id,occurrence['observed_at'],occurrence['environment'])
    def _confirmed_regression(self,db,bug_id,occurrence_id,observed_at,environment):
        scope=(self.tenant_id,self.project_id)
        delta=self._regression_delta(db,bug_id,observed_at,environment)
        if delta is None: return
        details={'occurrence_id':str(occurrence_id),'delta_s':delta}
        if abs(delta) <= 300:
            details['needs_reconcile']=True
            db.execute("INSERT INTO axis_events (tenant_id,project_id,bug_id,axis,environment,state,source,observed_at,received_at,sequence,details,outcome,delta_s) VALUES (%s,%s,%s,'verification','','suspected_regression','occurrence',%s,%s,0,%s,'ambiguous',%s)",(*scope,bug_id,observed_at,time.time(),Jsonb(details),delta))
        elif delta > 0:
            self._axis(db,bug_id,'verification','suspected_regression','occurrence',observed_at,0,details,'')
    def _regression_delta(self,db,bug_id,observed_at,environment):
        scope=(self.tenant_id,self.project_id,bug_id)
        triggers=[x['observed_at'] for x in db.execute("SELECT observed_at FROM axes WHERE tenant_id=%s AND project_id=%s AND bug_id=%s AND axis='verification' AND state='verified_fixed'",scope).fetchall()
                  if observed_at >= x['observed_at']-300]
        if environment:
            # A deploy counts only while the bug's counted merge requests were effective in the
            # occurrence's environment. The windows are rewritten by every containment job, so a
            # change of the linked MRs replaces them.
            rows=db.execute("""SELECT d.contained_windows FROM bug_deployments d
                WHERE d.tenant_id=%s AND d.project_id=%s AND d.bug_id=%s AND d.environment=%s""",(*scope,environment)).fetchall()
            for row in rows:
                for start,end in row['contained_windows']:
                    if observed_at >= start-300 and (end is None or observed_at < end): triggers.append(start)
        return observed_at-max(triggers) if triggers else None
    def should_run_ai(self, occurrence_id):
        with self.connect() as db:
            row=db.execute("SELECT bug_id,environment FROM occurrences WHERE tenant_id=%s AND project_id=%s AND id=%s",(self.tenant_id,self.project_id,occurrence_id)).fetchone()
            if not row: raise ValueError('occurrence unavailable')
            confirmed=db.execute("SELECT 1 FROM candidates WHERE tenant_id=%s AND project_id=%s AND occurrence_id=%s AND decision='confirm'",(self.tenant_id,self.project_id,occurrence_id)).fetchone()
            axes=db.execute("SELECT axis,state,environment,details FROM axes WHERE tenant_id=%s AND project_id=%s AND bug_id=%s",(self.tenant_id,self.project_id,row['bug_id'])).fetchall()
            # An unconfirmed state is no evidence of an active fix, but on the verification axis the
            # uncertainty itself may hide a regression, so it must push toward running AI.
            if any(x['axis']=='verification' and x['details'].get('needs_reconcile',False) for x in axes):
                return True,'verification conflict'
            axes=[x for x in axes if not x['details'].get('needs_reconcile',False)]
            states={(x['axis'],x['state']) for x in axes}
            if ('verification','suspected_regression') in states: return True,'suspected regression'
            active=bool(states & {('execution','queued'),('execution','start_unknown'),('execution','running'),('code_change','open'),('code_change','awaiting_merge')})
            # A deploy counts only when the derived row says every counted MR of the bug is
            # effective in the current deployment of the occurrence's environment (see deploy_link),
            # never by equal commit strings. A row kept while a job is pending keeps its last answer.
            deployed=bool(row['environment'] and db.execute(
                "SELECT 1 FROM bug_deployments WHERE tenant_id=%s AND project_id=%s AND bug_id=%s AND environment=%s AND state='deployed'",
                (self.tenant_id,self.project_id,row['bug_id'],row['environment'])).fetchone())
            active = active or deployed
            if confirmed and active: return False,'confirmed duplicate with active fix'
            return True,'no confirmed duplicate with active fix'
    def get(self, bug_id):
        with self.connect() as db:
            result=db.execute('''SELECT b.id,count(o.id) AS occurrences FROM bugs b LEFT JOIN occurrences o
                ON o.tenant_id=b.tenant_id AND o.project_id=b.project_id AND o.bug_id=b.id
                WHERE b.tenant_id=%s AND b.project_id=%s AND b.id=%s GROUP BY b.id''', (self.tenant_id,self.project_id,bug_id)).fetchone()
            if result is not None:
                result['regression_candidates']=db.execute("SELECT observed_at,details,delta_s FROM axis_events WHERE tenant_id=%s AND project_id=%s AND bug_id=%s AND outcome='candidate' ORDER BY id",(self.tenant_id,self.project_id,bug_id)).fetchall()
                result['deployments']=[_deployment_view(x) for x in self._deployment_rows(db,bug_id)]
                result['merge_requests']=self._merge_request_views(db,bug_id)
            return result
    def _merge_request_views(self,db,bug_id):
        """BugView.merge_requests: linked MRs with supersession and their events in event_time order."""
        out=[]
        for link in self.containment.links(db,bug_id):
            events=db.execute('''SELECT state,merge_commit,revert_commit,merged_at,event_time,outcome FROM merge_request_events WHERE tenant_id=%s AND project_id=%s
                AND gitlab_project_id=%s AND mr_id=%s ORDER BY event_time,id''',(self.tenant_id,self.project_id,link['gitlab_project_id'],link['mr_id'])).fetchall()
            out.append({'gitlab_project_id':link['gitlab_project_id'],'mr_id':link['mr_id'],'superseded_by':link['superseded_by'],'superseded_at':_iso(link['superseded_at']),
                'events':[{'kind':'merge_request','gitlab_project_id':link['gitlab_project_id'],'mr_id':link['mr_id'],'state':e['state'],'merge_commit':e['merge_commit'],
                    'revert_commit':e['revert_commit'],'merged_at':_iso(e['merged_at']),'event_time':_iso(e['event_time']),'outcome':e['outcome']} for e in events]})
        return out
    def deployments(self, bug_id):
        with self.connect() as db:
            return self._deployment_rows(db,bug_id)
    def _deployment_rows(self,db,bug_id):
        return db.execute('''SELECT b.gitlab_project_id,b.environment,b.state,b.containment,b.reason,b.fix_commit,b.deployment_id,b.version,b.commit,b.event_time,b.check_method,b.contained_merge_commit,
            b.contained_revert_commit,b.contained_windows,b.checked_at,b.evaluated_at,b.fresh_until,b.recheck_pending,b.unchecked_since,
            (SELECT d.received_at FROM deployments d WHERE d.tenant_id=b.tenant_id AND d.project_id=b.project_id AND d.gitlab_project_id=b.gitlab_project_id
              AND d.deployment_id=b.deployment_id AND d.state='deployed') AS received_at
            FROM bug_deployments b WHERE b.tenant_id=%s AND b.project_id=%s AND b.bug_id=%s ORDER BY b.gitlab_project_id,b.environment''',(self.tenant_id,self.project_id,bug_id)).fetchall()
    def axis(self, bug_id, axis, state, source, observed_at, sequence, details, environment=''):
        """Store one axis observation. A code_change observation that names a commit and a GitLab
        project but no mr_id stands for the bug's single fix: when it applies, the bug's commit-named
        MR link is replaced by one for that commit (merged) or removed (any other state), which
        bumps the bug revision and queues its containment job. Observations with an mr_id come from
        merge_request_event and change only the axis here."""
        if axis == 'deployment': raise ValueError('deployment state is derived from record_deployment')
        if environment: raise ValueError('environment applies only to deployments')
        with self.connect() as db:
            applied=self._axis(db,bug_id,axis,state,source,observed_at,sequence,details,environment)
            if applied and axis == 'code_change' and not (isinstance(details,dict) and details.get('mr_id')):
                self._axis_fix(db,bug_id)
        self._drain()
        return applied
    def _axis_fix(self,db,bug_id):
        row=db.execute("SELECT state,observed_at,details FROM axes WHERE tenant_id=%s AND project_id=%s AND bug_id=%s AND axis='code_change' AND environment=''",(self.tenant_id,self.project_id,bug_id)).fetchone()
        d=row['details']
        usable=row['state']=='merged' and not d.get('needs_reconcile',False) and d.get('commit') and d.get('gitlab_project_id')
        target=(d['gitlab_project_id'],AXIS_MR_PREFIX+d['commit']) if usable else None
        old=[(x['gitlab_project_id'],x['mr_id']) for x in db.execute("SELECT gitlab_project_id,mr_id FROM bug_merge_requests WHERE tenant_id=%s AND project_id=%s AND bug_id=%s AND mr_id LIKE %s",
            (self.tenant_id,self.project_id,bug_id,AXIS_MR_PREFIX+'%')).fetchall()]
        for gp,mr in old:
            if (gp,mr) != target: self.containment.unlink_mr(bug_id,gp,mr,'registry','code_change observation replaced the fix',source='axis',db=db)
        if target and target not in old:
            gp,mr=target
            db.execute('''INSERT INTO merge_requests (tenant_id,project_id,gitlab_project_id,mr_id,state,merge_commit,event_time) VALUES (%s,%s,%s,%s,'merged',%s,%s)
                ON CONFLICT DO NOTHING''',(self.tenant_id,self.project_id,gp,mr,d['commit'],row['observed_at']))
            db.execute('''INSERT INTO mr_merge_times (tenant_id,project_id,gitlab_project_id,mr_id,source,merged_at,recorded_at) VALUES (%s,%s,%s,%s,'merged_event_time',%s,%s)
                ON CONFLICT DO NOTHING''',(self.tenant_id,self.project_id,gp,mr,row['observed_at'],time.time()))
            self.containment.link_mr(bug_id,gp,mr,'registry','code_change observation',source='axis',db=db)
    def merge_request_event(self, gitlab_project_id, mr_id, state, event_time, merge_commit=None, revert_commit=None, merged_at=None):
        """One normalized GitLab MR event (see containment.Containment.merge_request_event)."""
        outcome=self.containment.merge_request_event(gitlab_project_id,mr_id,state,event_time,merge_commit,revert_commit,merged_at)
        self._drain()
        return outcome
    def link_merge_request(self, bug_id, gitlab_project_id, mr_id, actor, reason, source='adapter'):
        added=self.containment.link_mr(bug_id,gitlab_project_id,mr_id,actor,reason,source)
        if added:
            with self.connect() as db: self.containment._code_change_axis(db,bug_id,gitlab_project_id,mr_id)
        self._drain()
        return added
    def unlink_merge_request(self, bug_id, gitlab_project_id, mr_id, actor, reason):
        removed=self.containment.unlink_mr(bug_id,gitlab_project_id,mr_id,actor,reason)
        self._drain()
        return removed
    def supersede_merge_request(self, bug_id, gitlab_project_id, mr_id, superseded_by, actor, reason, source='operator'):
        changed=self.containment.supersede_mr(bug_id,gitlab_project_id,mr_id,superseded_by,actor,reason,source)
        self._drain()
        return changed
    def set_merge_time(self, gitlab_project_id, mr_id, merged_at, actor, reason):
        self.containment.set_merge_time(gitlab_project_id,mr_id,merged_at,actor,reason)
        self._drain()
        return True
    def record_deployment(self, gitlab_project_id, environment, deployment_id, version, commit, state, event_time, native_status):
        """Store one trusted deployment status event.

        GitLab sends one hook per status change of a deployment, so the identity is (gitlab_project_id,
        deployment_id, state, native_status): running then success on one id are two events. The
        same identity with other content raises 'deployment changed'. Only native success maps to
        state deployed; every other status is stored as evidence and changes no derived state. A
        stored successful deployment bumps the pair's version, marks its rows pending and queues
        one fan-out in the same transaction, so a crash after the insert cannot lose the recheck.
        """
        fields=(gitlab_project_id,environment,deployment_id,version,commit,native_status)
        if (not all(isinstance(x,str) and x for x in fields) or state not in DEPLOYMENT_EVENT_STATES
                or state != event_state(native_status)):
            raise ValueError('invalid deployment event')
        event_time=float(event_time); now=time.time()
        if event_time > now+300: raise ValueError('event_time_in_future')
        with self.connect() as db:
            stored=db.execute('''INSERT INTO deployments (tenant_id,project_id,gitlab_project_id,environment,deployment_id,version,commit,state,native_status,event_time,received_at)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING RETURNING deployment_id''',(self.tenant_id,self.project_id,gitlab_project_id,environment,deployment_id,version,commit,state,native_status,event_time,now)).fetchone()
            if not stored:
                old=db.execute('SELECT environment,version,commit,event_time FROM deployments WHERE tenant_id=%s AND project_id=%s AND gitlab_project_id=%s AND deployment_id=%s AND state=%s AND native_status=%s',(self.tenant_id,self.project_id,gitlab_project_id,deployment_id,state,native_status)).fetchone()
                if (old['environment'],old['version'],old['commit'],old['event_time']) != (environment,version,commit,event_time): raise ValueError('deployment changed')
            elif state == 'deployed':
                self.containment.deployment_stored(db,gitlab_project_id,environment)
        self._drain()
        return stored is not None
    def recheck_deployments(self, bug_id=None, gitlab_project_id=None, environment=None, only_unchecked=False):
        """Queue containment work and, inline, run it. Returns the number of rows written.

        only_unchecked is the scheduled run: every bug with a pending or unsettled row, plus dead
        letters older than CONTAINMENT_DEAD_LETTER_RECHECK_SECONDS. A bug_id queues that bug; a
        pair queues its fan-out; with no argument every bug with a linked MR is queued.
        """
        scope=(self.tenant_id,self.project_id)
        with self.connect() as db:
            if only_unchecked:
                pass
            elif bug_id is not None:
                rev=db.execute('SELECT revision FROM bugs WHERE tenant_id=%s AND project_id=%s AND id=%s',(*scope,bug_id)).fetchone()
                if rev: self.containment.enqueue(db,bug_id,rev['revision'],'recheck')
            elif gitlab_project_id is not None:
                envs=[environment] if environment else [x['environment'] for x in db.execute('SELECT environment FROM deployment_pairs WHERE tenant_id=%s AND project_id=%s AND gitlab_project_id=%s',(*scope,gitlab_project_id)).fetchall()]
                for env in envs:
                    db.execute('''INSERT INTO containment_fanouts (tenant_id,project_id,gitlab_project_id,environment,state,requested_version) VALUES (%s,%s,%s,%s,'pending',0)
                        ON CONFLICT (tenant_id,project_id,gitlab_project_id,environment) WHERE state='pending' DO NOTHING''',(*scope,gitlab_project_id,env))
            else:
                for b in db.execute('SELECT DISTINCT l.bug_id,b.revision FROM bug_merge_requests l JOIN bugs b ON b.tenant_id=l.tenant_id AND b.project_id=l.project_id AND b.id=l.bug_id WHERE l.tenant_id=%s AND l.project_id=%s',scope).fetchall():
                    self.containment.enqueue(db,b['bug_id'],b['revision'],'recheck')
        if only_unchecked: self.containment.scheduled_recheck()
        return self.containment.drain()
    def _late_regressions(self,db,bug_id):
        """Flag linked occurrences that arrived before the deploy evidence that makes them regressions."""
        scope=(self.tenant_id,self.project_id)
        linked=db.execute("""SELECT o.id,o.observed_at,o.environment,c.decision FROM candidates c JOIN occurrences o ON o.tenant_id=c.tenant_id AND o.project_id=c.project_id AND o.id=c.occurrence_id
            WHERE c.tenant_id=%s AND c.project_id=%s AND c.bug_id=%s AND (c.decision IS NULL OR c.decision='confirm') AND o.environment<>''
            AND NOT EXISTS (SELECT 1 FROM axis_events e WHERE e.tenant_id=c.tenant_id AND e.project_id=c.project_id AND e.bug_id=c.bug_id AND e.source='occurrence' AND e.details->>'occurrence_id'=o.id::text)""",(*scope,bug_id)).fetchall()
        for occ in linked:
            if occ['decision'] == 'confirm':
                self._confirmed_regression(db,bug_id,occ['id'],occ['observed_at'],occ['environment'])
                continue
            delta=self._regression_delta(db,bug_id,occ['observed_at'],occ['environment'])
            if delta is not None:
                db.execute("INSERT INTO axis_events (tenant_id,project_id,bug_id,axis,environment,state,source,observed_at,received_at,sequence,details,outcome,delta_s) VALUES (%s,%s,%s,'verification','','suspected_regression','occurrence',%s,%s,0,%s,'candidate',%s)",(*scope,bug_id,occ['observed_at'],time.time(),Jsonb({'occurrence_id':str(occ['id'])}),delta))
    def _axis(self,db,bug_id,axis,state,source,observed_at,sequence,details,environment):
        return self._axis_outcome(db,bug_id,axis,state,source,observed_at,sequence,details,environment) in ('applied','tie_kept')
    def _axis_outcome(self,db,bug_id,axis,state,source,observed_at,sequence,details,environment):
        """Store one observation; returns its recorded outcome (applied, tie_kept, stale, future, invalid)."""
        from lifecycle import apply
        bug=db.execute('SELECT id FROM bugs WHERE tenant_id=%s AND project_id=%s AND id=%s FOR UPDATE',(self.tenant_id,self.project_id,bug_id)).fetchone()
        if not bug: raise ValueError('bug unavailable')
        row=db.execute('SELECT state,source,observed_at,sequence,details FROM axes WHERE tenant_id=%s AND project_id=%s AND bug_id=%s AND axis=%s AND environment=%s',(self.tenant_id,self.project_id,bug_id,axis,environment)).fetchone()
        axes={axis:row} if row else {}
        now=time.time()
        try:
            applied=apply(axes,axis,state,source,observed_at,sequence,details)
            outcome='tie_kept' if applied == 'tie_kept' else ('applied' if applied else 'stale')
        except (ValueError, TypeError):
            applied=False
            outcome='future' if observed_at > now+300 else 'invalid'
        db.execute('INSERT INTO axis_events (tenant_id,project_id,bug_id,axis,environment,state,source,observed_at,received_at,sequence,details,outcome,delta_s) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)',(self.tenant_id,self.project_id,bug_id,axis,environment,state,source,observed_at,now,sequence,Jsonb(details),outcome,observed_at-now if outcome=='future' else None))
        if not applied: return outcome
        details=axes[axis]['details']
        db.execute('''INSERT INTO axes VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
            ON CONFLICT (tenant_id,project_id,bug_id,axis,environment) DO UPDATE SET
            state=excluded.state,source=excluded.source,observed_at=excluded.observed_at,sequence=excluded.sequence,details=excluded.details''',
            (self.tenant_id,self.project_id,bug_id,axis,environment,axes[axis]['state'],axes[axis]['source'],axes[axis]['observed_at'],axes[axis]['sequence'],Jsonb(details)))
        return outcome
    def bind_channel(self, channel_id):
        """Record that a Buzz channel belongs to this tenant/project. A channel has one scope only."""
        if not isinstance(channel_id,str) or not channel_id: raise ValueError('channel required')
        with self.connect() as db:
            db.execute('INSERT INTO channel_scopes VALUES (%s,%s,%s,%s) ON CONFLICT DO NOTHING',(channel_id,self.tenant_id,self.project_id,time.time()))
            row=db.execute('SELECT tenant_id,project_id FROM channel_scopes WHERE channel_id=%s',(channel_id,)).fetchone()
        if (row['tenant_id'],row['project_id']) != (self.tenant_id,self.project_id): raise ValueError('channel belongs to another scope')
    def bind_message(self, alert_event_id, channel_id, buzz_event_id, bug_id, event_time):
        """Bind one Buzz message to one bug. Returns False when the binding already exists."""
        if not all(isinstance(x,str) and x for x in (alert_event_id,channel_id,buzz_event_id)): raise ValueError('invalid binding')
        event_time=float(event_time)
        if event_time > time.time()+300: raise ValueError('event_time_in_future')
        try:
            with self.connect() as db:
                return db.execute('''INSERT INTO message_bindings (tenant_id,project_id,channel_id,buzz_event_id,bug_id,alert_event_id,event_time,received_at)
                    VALUES (%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING RETURNING 1''',(self.tenant_id,self.project_id,channel_id,buzz_event_id,bug_id,alert_event_id,event_time,time.time())).fetchone() is not None
        except psycopg.errors.ForeignKeyViolation: raise ValueError('channel or bug not in this scope')
    def bound_channels(self, bug_id):
        with self.connect() as db:
            return [r['channel_id'] for r in db.execute('SELECT DISTINCT channel_id FROM message_bindings WHERE tenant_id=%s AND project_id=%s AND bug_id=%s ORDER BY channel_id',(self.tenant_id,self.project_id,bug_id)).fetchall()]
    def message_bugs(self, channel_id, buzz_event_id):
        with self.connect() as db:
            return [str(r['bug_id']) for r in db.execute('SELECT bug_id FROM message_bindings WHERE tenant_id=%s AND project_id=%s AND channel_id=%s AND buzz_event_id=%s ORDER BY bug_id',(self.tenant_id,self.project_id,channel_id,buzz_event_id)).fetchall()]
    def axes(self, bug_id):
        with self.connect() as db:
            return db.execute('SELECT axis,environment,state,source,observed_at,sequence,details FROM axes WHERE tenant_id=%s AND project_id=%s AND bug_id=%s ORDER BY axis,environment',(self.tenant_id,self.project_id,bug_id)).fetchall()

def _lock_bugs(db,scope,bug_ids,mode):
    """Row-lock bugs in id order, so callers that lock several bugs cannot deadlock each other."""
    ids=sorted({str(x) for x in bug_ids})
    if ids: db.execute('SELECT id FROM bugs WHERE tenant_id=%s AND project_id=%s AND id=ANY(%s::uuid[]) ORDER BY id FOR '+mode,(*scope,ids))

def resolve_channel(dsn, channel_id):
    """The (tenant_id, project_id) a channel belongs to, or None. The primary key makes it unique."""
    with psycopg.connect(dsn,row_factory=dict_row,connect_timeout=5) as db:
        row=db.execute('SELECT tenant_id,project_id FROM channel_scopes WHERE channel_id=%s',(channel_id,)).fetchone()
    return (row['tenant_id'],row['project_id']) if row else None

def recheck_metrics():
    """Prometheus counters of the containment jobs run in this process."""
    return metrics_text()

def _iso(seconds):
    if seconds is None or seconds in (float('inf'),float('-inf')): return None
    return datetime.datetime.fromtimestamp(seconds,datetime.timezone.utc).isoformat().replace('+00:00','Z')

def _deployment_view(row):
    """One BugView.deployments entry: the pair's state with its own linkage evidence.

    stale is recheck_pending (a job for the bug or a fan-out for the pair has not re-evaluated the
    row yet) or a dead-lettered job's write, whose fresh_until is already past.
    """
    stale=bool(row['recheck_pending']) or (row['fresh_until'] is not None and time.time() > row['fresh_until'])
    return {
        'gitlab_project_id': row['gitlab_project_id'], 'environment': row['environment'], 'state': row['state'],
        'version': row['version'], 'commit': row['commit'],
        'evidence': {
            'source': 'deployment', 'event_time': _iso(row['event_time']), 'received_at': _iso(row.get('received_at')),
            'sequence': None, 'fresh_until': _iso(row['fresh_until']), 'stale': stale, 'reference': row['deployment_id'],
            'deployed_commit': row['commit'], 'contained_merge_commit': row['contained_merge_commit'],
            'contained_revert_commit': row['contained_revert_commit'],
            'check_method': row['check_method'], 'containment': row['containment'], 'reason': row['reason'],
            'recheck_pending': bool(row['recheck_pending']), 'unchecked_since': _iso(row['unchecked_since']),
            'evaluated_at': _iso(row['evaluated_at']),
        },
    }
