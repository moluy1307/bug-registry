-- Grouping by an external tracker (GlitchTip issue) is kept per occurrence as evidence. It makes
-- duplicate candidates, never a merge.
ALTER TABLE occurrences ADD COLUMN group_key text CHECK (group_key <> '');
CREATE INDEX occurrences_group ON occurrences (tenant_id,project_id,group_key) WHERE group_key IS NOT NULL;

-- A GitLab issue that names a bug; an MR that closes the issue is linked to that bug.
CREATE TABLE gitlab_issue_links (
 tenant_id text NOT NULL, project_id text NOT NULL, gitlab_project_id text NOT NULL, issue_iid text NOT NULL,
 bug_id uuid NOT NULL, state text NOT NULL, event_time double precision NOT NULL,
 PRIMARY KEY (tenant_id,project_id,gitlab_project_id,issue_iid,bug_id),
 FOREIGN KEY (tenant_id,project_id,bug_id) REFERENCES bugs(tenant_id,project_id,id)
);

-- Pipeline status per MR head, evidence for CI only; it never implies verification.
CREATE TABLE gitlab_pipelines (
 tenant_id text NOT NULL, project_id text NOT NULL, gitlab_project_id text NOT NULL, pipeline_id text NOT NULL,
 mr_id text, state text NOT NULL CHECK (state IN ('pending','running','passed','failed','canceled','unknown')),
 native_status text NOT NULL, event_time double precision NOT NULL, url text,
 PRIMARY KEY (tenant_id,project_id,gitlab_project_id,pipeline_id)
);

-- One Archon run per dispatch. The dispatch key is sent as Idempotency-Key, so a retried or
-- reconciled dispatch finds the same run.
CREATE TABLE archon_runs (
 tenant_id text NOT NULL, project_id text NOT NULL, dispatch_key text NOT NULL, bug_id uuid NOT NULL,
 run_id text, state text NOT NULL CHECK (state IN ('queued','start_unknown','running','failed','done')),
 failure_kind text CHECK (failure_kind IN ('timeout','quota','context','error')),
 dispatched_at double precision NOT NULL, event_time double precision NOT NULL, sequence bigint NOT NULL DEFAULT 0,
 reconciled_at double precision,
 PRIMARY KEY (tenant_id,project_id,dispatch_key),
 UNIQUE (tenant_id,project_id,run_id),
 FOREIGN KEY (tenant_id,project_id,bug_id) REFERENCES bugs(tenant_id,project_id,id)
);
CREATE INDEX archon_runs_unknown ON archon_runs (tenant_id,project_id) WHERE state='start_unknown';
