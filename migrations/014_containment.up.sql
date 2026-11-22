-- Deployment rows are derived from the set of merge requests linked to a bug, not from one fix
-- commit. A merge request carries its merge commit, an optional revert commit and merge-time
-- evidence; ancestry answers are stored once per commit pair and kept. Derivation runs in
-- containment jobs, one pending and one running slot per bug, fenced by a per-bug revision and
-- a per-(gitlab project, environment) deployment-set version.

ALTER TABLE bugs ADD COLUMN revision bigint NOT NULL DEFAULT 0;

-- Current state of one merge request, in event_time order per MR. A late older event is kept in
-- merge_request_events as evidence only.
CREATE TABLE merge_requests (
 tenant_id text NOT NULL, project_id text NOT NULL,
 gitlab_project_id text NOT NULL CHECK (gitlab_project_id <> ''), mr_id text NOT NULL CHECK (mr_id <> ''),
 state text NOT NULL CHECK (state IN ('opened','merged','closed','reverted','unknown')),
 merge_commit text CHECK (merge_commit <> ''), revert_commit text CHECK (revert_commit <> ''),
 event_time double precision NOT NULL,
 CHECK (state NOT IN ('merged','reverted') OR merge_commit IS NOT NULL),
 CHECK (state <> 'reverted' OR revert_commit IS NOT NULL),
 PRIMARY KEY (tenant_id,project_id,gitlab_project_id,mr_id)
);
CREATE TABLE merge_request_events (
 id bigserial PRIMARY KEY,
 tenant_id text NOT NULL, project_id text NOT NULL, gitlab_project_id text NOT NULL, mr_id text NOT NULL,
 state text NOT NULL, merge_commit text, revert_commit text, merged_at double precision,
 event_time double precision NOT NULL, received_at double precision NOT NULL,
 outcome text NOT NULL CHECK (outcome IN ('applied','evidence')),
 FOREIGN KEY (tenant_id,project_id,gitlab_project_id,mr_id) REFERENCES merge_requests(tenant_id,project_id,gitlab_project_id,mr_id)
);
-- merged and reverted keep one identity per merge commit: a re-emission with other content is a conflict.
CREATE UNIQUE INDEX merge_request_events_terminal ON merge_request_events (tenant_id,project_id,gitlab_project_id,mr_id,state,merge_commit) WHERE state IN ('merged','reverted');
CREATE INDEX merge_request_events_mr ON merge_request_events (tenant_id,project_id,gitlab_project_id,mr_id,event_time);

-- Merge-time evidence, GitLab server times or an operator repair. The first value per source is kept.
CREATE TABLE mr_merge_times (
 tenant_id text NOT NULL, project_id text NOT NULL, gitlab_project_id text NOT NULL, mr_id text NOT NULL,
 source text NOT NULL CHECK (source IN ('merged_event_time','reverted_merged_at','operator_merged_at')),
 merged_at double precision NOT NULL, recorded_at double precision NOT NULL,
 PRIMARY KEY (tenant_id,project_id,gitlab_project_id,mr_id,source)
);

CREATE TABLE bug_merge_requests (
 tenant_id text NOT NULL, project_id text NOT NULL, bug_id uuid NOT NULL,
 gitlab_project_id text NOT NULL, mr_id text NOT NULL,
 superseded_by_mr_id text, superseded_at double precision, linked_at double precision NOT NULL,
 CHECK (superseded_by_mr_id IS NULL OR superseded_by_mr_id <> mr_id),
 PRIMARY KEY (tenant_id,project_id,bug_id,gitlab_project_id,mr_id),
 FOREIGN KEY (tenant_id,project_id,bug_id) REFERENCES bugs(tenant_id,project_id,id),
 FOREIGN KEY (tenant_id,project_id,gitlab_project_id,mr_id) REFERENCES merge_requests(tenant_id,project_id,gitlab_project_id,mr_id)
);
CREATE INDEX bug_merge_requests_mr ON bug_merge_requests (tenant_id,project_id,gitlab_project_id,mr_id);

-- Link, supersession and merge-time repair audit.
CREATE TABLE mr_audit (
 id bigserial PRIMARY KEY,
 tenant_id text NOT NULL, project_id text NOT NULL, bug_id uuid, gitlab_project_id text NOT NULL, mr_id text NOT NULL,
 action text NOT NULL, before jsonb, after jsonb, source text NOT NULL, actor text NOT NULL, reason text NOT NULL,
 at double precision NOT NULL
);

-- Immutable git facts: does deployed_commit contain checked_commit.
CREATE TABLE ancestry_facts (
 tenant_id text NOT NULL, project_id text NOT NULL, gitlab_project_id text NOT NULL,
 deployed_commit text NOT NULL, checked_commit text NOT NULL, contains boolean NOT NULL,
 method text NOT NULL, checked_at double precision NOT NULL,
 PRIMARY KEY (tenant_id,project_id,gitlab_project_id,deployed_commit,checked_commit)
);

-- Deployment-set version per pair, bumped whenever a successful deployment of the pair is stored.
CREATE TABLE deployment_pairs (
 tenant_id text NOT NULL, project_id text NOT NULL, gitlab_project_id text NOT NULL, environment text NOT NULL,
 version bigint NOT NULL DEFAULT 0,
 PRIMARY KEY (tenant_id,project_id,gitlab_project_id,environment)
);
INSERT INTO deployment_pairs (tenant_id,project_id,gitlab_project_id,environment,version)
 SELECT tenant_id,project_id,gitlab_project_id,environment,count(*) FROM deployments WHERE state='deployed' GROUP BY 1,2,3,4;

CREATE SEQUENCE containment_fence_seq;

CREATE TABLE containment_jobs (
 id bigserial PRIMARY KEY,
 tenant_id text NOT NULL, project_id text NOT NULL, bug_id uuid NOT NULL,
 state text NOT NULL CHECK (state IN ('pending','running','done','dead_letter','abandoned')),
 requested_revision bigint NOT NULL, read_revision bigint,
 enqueued_at timestamptz NOT NULL DEFAULT now(), not_before timestamptz NOT NULL DEFAULT now(),
 attempts integer NOT NULL DEFAULT 0, lease_owner text, lease_until timestamptz, started_at timestamptz,
 fence_generation bigint NOT NULL DEFAULT 0, last_error text, parked_triggers integer NOT NULL DEFAULT 0,
 finished_at timestamptz, resolved_at timestamptz, resolved_by text, resolve_reason text,
 FOREIGN KEY (tenant_id,project_id,bug_id) REFERENCES bugs(tenant_id,project_id,id)
);
CREATE UNIQUE INDEX containment_jobs_one_pending ON containment_jobs (tenant_id,project_id,bug_id) WHERE state='pending';
CREATE UNIQUE INDEX containment_jobs_one_running ON containment_jobs (tenant_id,project_id,bug_id) WHERE state='running';
-- At most one unresolved dead letter per bug: later triggers are parked on it.
CREATE UNIQUE INDEX containment_jobs_one_open_dead_letter ON containment_jobs (tenant_id,project_id,bug_id) WHERE state='dead_letter' AND resolved_at IS NULL;
CREATE INDEX containment_jobs_ready ON containment_jobs (tenant_id,project_id,not_before) WHERE state='pending';

CREATE TABLE containment_fanouts (
 id bigserial PRIMARY KEY,
 tenant_id text NOT NULL, project_id text NOT NULL, gitlab_project_id text NOT NULL, environment text NOT NULL,
 state text NOT NULL CHECK (state IN ('pending','running','done','dead_letter','abandoned')),
 requested_version bigint NOT NULL, last_bug_id uuid,
 enqueued_at timestamptz NOT NULL DEFAULT now(), not_before timestamptz NOT NULL DEFAULT now(),
 attempts integer NOT NULL DEFAULT 0, lease_owner text, lease_until timestamptz, started_at timestamptz,
 fence_generation bigint NOT NULL DEFAULT 0, last_error text, parked_triggers integer NOT NULL DEFAULT 0,
 finished_at timestamptz, resolved_at timestamptz, resolved_by text, resolve_reason text
);
CREATE UNIQUE INDEX containment_fanouts_one_pending ON containment_fanouts (tenant_id,project_id,gitlab_project_id,environment) WHERE state='pending';
CREATE UNIQUE INDEX containment_fanouts_one_running ON containment_fanouts (tenant_id,project_id,gitlab_project_id,environment) WHERE state='running';
CREATE UNIQUE INDEX containment_fanouts_one_open_dead_letter ON containment_fanouts (tenant_id,project_id,gitlab_project_id,environment) WHERE state='dead_letter' AND resolved_at IS NULL;

-- Derived rows use the effectiveness vocabulary and reasons of the containment rule.
ALTER TABLE bug_deployments DROP CONSTRAINT bug_deployments_unchecked_since_check;
ALTER TABLE bug_deployments DROP CONSTRAINT bug_deployments_containment_check;
ALTER TABLE bug_deployments ALTER COLUMN fix_commit DROP NOT NULL;
ALTER TABLE bug_deployments ADD COLUMN contained_revert_commit text;
ALTER TABLE bug_deployments ADD COLUMN evaluated_at double precision;
ALTER TABLE bug_deployments ADD COLUMN fresh_until double precision;
-- Rows of the older derivation are rebuilt by the containment jobs queued below; until then they
-- are kept, marked pending and rendered stale.
UPDATE bug_deployments SET
 containment = CASE containment WHEN 'contained' THEN 'effective' WHEN 'not_contained' THEN 'not_effective' ELSE 'undetermined' END,
 reason = CASE WHEN state = 'unknown' THEN 'recheck_pending' ELSE NULL END,
 recheck_pending = true, unchecked_since = coalesce(unchecked_since, extract(epoch from now()));
ALTER TABLE bug_deployments ADD CONSTRAINT bug_deployments_containment_check CHECK (containment IN ('effective','not_effective','undetermined'));
ALTER TABLE bug_deployments ADD CONSTRAINT bug_deployments_reason_check CHECK (
 (state = 'unknown') = (reason IS NOT NULL) AND
 (reason IS NULL OR reason IN ('current_undetermined','merge_time_unknown','window_cap_exceeded','window_undetermined','containment_dead_letter','recheck_pending')));
-- unchecked_since marks rows a later job can still settle: pending, or unknown for a missing fact or a dead letter.
ALTER TABLE bug_deployments ADD CONSTRAINT bug_deployments_unchecked_since_check CHECK (
 (unchecked_since IS NOT NULL) = (recheck_pending OR coalesce(reason IN ('current_undetermined','window_undetermined','containment_dead_letter','recheck_pending'), false)));

-- The single fix commit of the older model becomes one linked merge request per bug, named after
-- its commit, with the axis observation time as GitLab merge time.
INSERT INTO merge_requests (tenant_id,project_id,gitlab_project_id,mr_id,state,merge_commit,event_time)
 SELECT DISTINCT ON (tenant_id,project_id,details->>'gitlab_project_id','commit:'||(details->>'commit'))
  tenant_id,project_id,details->>'gitlab_project_id','commit:'||(details->>'commit'),'merged',details->>'commit',observed_at
 FROM axes WHERE axis='code_change' AND environment='' AND state='merged'
  AND NOT coalesce((details->>'needs_reconcile')::boolean,false)
  AND coalesce(details->>'commit','')<>'' AND coalesce(details->>'gitlab_project_id','')<>''
 ORDER BY tenant_id,project_id,details->>'gitlab_project_id','commit:'||(details->>'commit'),observed_at;
INSERT INTO mr_merge_times (tenant_id,project_id,gitlab_project_id,mr_id,source,merged_at,recorded_at)
 SELECT tenant_id,project_id,gitlab_project_id,mr_id,'merged_event_time',event_time,extract(epoch from now()) FROM merge_requests;
INSERT INTO bug_merge_requests (tenant_id,project_id,bug_id,gitlab_project_id,mr_id,linked_at)
 SELECT tenant_id,project_id,bug_id,details->>'gitlab_project_id','commit:'||(details->>'commit'),observed_at
 FROM axes WHERE axis='code_change' AND environment='' AND state='merged'
  AND NOT coalesce((details->>'needs_reconcile')::boolean,false)
  AND coalesce(details->>'commit','')<>'' AND coalesce(details->>'gitlab_project_id','')<>'';
INSERT INTO containment_jobs (tenant_id,project_id,bug_id,state,requested_revision)
 SELECT DISTINCT tenant_id,project_id,bug_id,'pending',0 FROM (
  SELECT tenant_id,project_id,bug_id FROM bug_merge_requests UNION SELECT tenant_id,project_id,bug_id FROM bug_deployments) s;
