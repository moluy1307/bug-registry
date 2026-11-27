"""Scoped canonical bugs and explicitly reviewed duplicate candidates."""
import os
import time
import uuid
from security import Principal
from deploy_link import DEPLOYMENT_EVENT_STATES, event_state
from containment import Containment, metrics_text
import dbpool
from psycopg.types.json import Jsonb
import psycopg
from psycopg.rows import dict_row
from domain.occurrence import OccurrenceRejected

# Merge requests named after their commit stand for a fix given as a code_change axis observation
# with only a commit, without a GitLab MR id.
AXIS_MR_PREFIX = 'commit:'

def lock_issue_evidence_scope(db, tenant, project):
    """Serialize issue evidence changes with a new Archon dispatch."""
    db.execute('''SELECT pg_advisory_xact_lock(hashtextextended(
        json_build_array(%s::text,%s::text,%s::text)::text,0))''',
        ('issue-evidence',tenant,project))

def issue_link_review_required(db, tenant, project, bug):
    return db.execute('''SELECT EXISTS (
        SELECT 1 FROM gitlab_issue_links raw WHERE (raw.tenant_id,raw.project_id,raw.bug_id)=(%s,%s,%s)
        AND NOT EXISTS (SELECT 1 FROM trusted_gitlab_issue_links trusted
          WHERE (trusted.tenant_id,trusted.project_id,trusted.gitlab_project_id,trusted.issue_iid,trusted.bug_id)=
                (raw.tenant_id,raw.project_id,raw.gitlab_project_id,raw.issue_iid,raw.bug_id))
        AND EXISTS (SELECT 1 FROM bug_merge_requests mr WHERE
          (mr.tenant_id,mr.project_id,mr.bug_id)=(raw.tenant_id,raw.project_id,raw.bug_id))
        ) AS required''',(tenant,project,bug)).fetchone()['required']

def lock_message_binding(db, tenant, project, channel, event):
    """Serialize writers and issue-link resolution for a single Buzz message."""
    db.execute('''SELECT pg_advisory_xact_lock(hashtextextended(
        json_build_array(%s::text,%s::text,%s::text,%s::text,%s::text)::text,0))''',
        ('message-binding',tenant,project,channel,event))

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
        """Record an idempotent occurrence and return unconfirmed candidates."""
        from application.occurrence import record_occurrence
        from infrastructure.occurrence_postgres import PostgresOccurrenceRepository
        return record_occurrence(PostgresOccurrenceRepository((self.tenant_id,self.project_id),self.connect,self._regression_delta),source,key,signature,observed_at,environment,group_key)
    def decide(self, occurrence_id, bug_id, decision, evidence, principal, expected_occurrence_bug=None):
        with self.connect() as db:
            self._decide(db,occurrence_id,bug_id,decision,evidence,principal,expected_occurrence_bug)
    def _decide(self, db, occurrence_id, bug_id, decision, evidence, principal, expected_occurrence_bug=None):
        """Run inside caller transaction, including its idempotency record."""
        from application.correlation import decide
        from infrastructure.correlation_postgres import PostgresCorrelationRepository
        return decide(PostgresCorrelationRepository((self.tenant_id,self.project_id),self._confirmed_regression),db,(self.tenant_id,self.project_id),occurrence_id,bug_id,decision,evidence,principal,expected_occurrence_bug)
    def _confirmed_regression(self,db,bug_id,occurrence_id,observed_at,environment):
        from infrastructure.regression_postgres import PostgresRegressionRepository
        return PostgresRegressionRepository((self.tenant_id,self.project_id),self._axis).confirmed_regression(db,bug_id,occurrence_id,observed_at,environment)
    def _regression_delta(self,db,bug_id,observed_at,environment):
        from infrastructure.regression_postgres import PostgresRegressionRepository
        return PostgresRegressionRepository((self.tenant_id,self.project_id),self._axis).regression_delta(db,bug_id,observed_at,environment)
    def should_run_ai(self, occurrence_id):
        with self.connect() as db:
            row=db.execute("SELECT bug_id,environment FROM occurrences WHERE tenant_id=%s AND project_id=%s AND id=%s",(self.tenant_id,self.project_id,occurrence_id)).fetchone()
            if not row: raise ValueError('occurrence unavailable')
            if issue_link_review_required(db,self.tenant_id,self.project_id,row['bug_id']):
                return False,'MR association requires review'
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
    def get(self,bug_id):
        from infrastructure.registry_reads_postgres import PostgresRegistryReads
        return PostgresRegistryReads((self.tenant_id,self.project_id),self.connect,self.containment.links).get(bug_id)
    def _merge_request_views(self,db,bug_id):
        from infrastructure.registry_reads_postgres import PostgresRegistryReads
        return PostgresRegistryReads((self.tenant_id,self.project_id),self.connect,self.containment.links)._merge_request_views(db,bug_id)
    def deployments(self,bug_id):
        from infrastructure.registry_reads_postgres import PostgresRegistryReads
        return PostgresRegistryReads((self.tenant_id,self.project_id),self.connect,self.containment.links).deployments(bug_id)
    def _deployment_rows(self,db,bug_id):
        from infrastructure.registry_reads_postgres import PostgresRegistryReads
        return PostgresRegistryReads((self.tenant_id,self.project_id),self.connect,self.containment.links)._deployment_rows(db,bug_id)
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
    def merge_request_event(self, gitlab_project_id, mr_id, state, event_time, merge_commit=None, revert_commit=None, merged_at=None, url=None):
        """One normalized GitLab MR event (see containment.Containment.merge_request_event)."""
        outcome=self.containment.merge_request_event(gitlab_project_id,mr_id,state,event_time,merge_commit,revert_commit,merged_at,url=url)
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
            WHERE c.tenant_id=%s AND c.project_id=%s AND c.bug_id=%s AND (c.decision IS NULL OR c.decision='confirm') AND o.source<>'graylog_alert' AND o.environment<>''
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
        """Persist a lifecycle observation in the caller's transaction."""
        from infrastructure.lifecycle_postgres import PostgresLifecycleRepository
        return PostgresLifecycleRepository((self.tenant_id,self.project_id)).apply(db,bug_id,axis,state,source,observed_at,sequence,details,environment)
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
                lock_issue_evidence_scope(db,self.tenant_id,self.project_id)
                lock_message_binding(db,self.tenant_id,self.project_id,channel_id,buzz_event_id)
                return db.execute('''INSERT INTO message_bindings (tenant_id,project_id,channel_id,buzz_event_id,bug_id,alert_event_id,event_time,received_at)
                    VALUES (%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING RETURNING 1''',(self.tenant_id,self.project_id,channel_id,buzz_event_id,bug_id,alert_event_id,event_time,time.time())).fetchone() is not None
        except psycopg.errors.ForeignKeyViolation: raise ValueError('channel or bug not in this scope')
    def resolve_alert_bugs(self,alert_event_id):
        from infrastructure.registry_reads_postgres import PostgresRegistryReads
        return PostgresRegistryReads((self.tenant_id,self.project_id),self.connect,self.containment.links).resolve_alert_bugs(alert_event_id)
    def bound_channels(self,bug_id):
        from infrastructure.registry_reads_postgres import PostgresRegistryReads
        return PostgresRegistryReads((self.tenant_id,self.project_id),self.connect,self.containment.links).bound_channels(bug_id)
    def message_bugs(self,channel_id,buzz_event_id):
        from infrastructure.registry_reads_postgres import PostgresRegistryReads
        return PostgresRegistryReads((self.tenant_id,self.project_id),self.connect,self.containment.links).message_bugs(channel_id,buzz_event_id)
    def axes(self,bug_id):
        from infrastructure.registry_reads_postgres import PostgresRegistryReads
        return PostgresRegistryReads((self.tenant_id,self.project_id),self.connect,self.containment.links).axes(bug_id)

from infrastructure.locking import lock_bugs as _lock_bugs

def resolve_channel(dsn, channel_id):
    """The (tenant_id, project_id) a channel belongs to, or None. The primary key makes it unique."""
    with psycopg.connect(dsn,row_factory=dict_row,connect_timeout=5) as db:
        row=db.execute('SELECT tenant_id,project_id FROM channel_scopes WHERE channel_id=%s',(channel_id,)).fetchone()
    return (row['tenant_id'],row['project_id']) if row else None

def recheck_metrics():
    """Prometheus counters of the containment jobs run in this process."""
    return metrics_text()

from application.views import iso as _iso, deployment_view as _deployment_view
