-- Raw deployment events, one row per GitLab deployment. Bug linkage is derived from them, so an
-- event that arrives before the merge it contains is still evaluated once the merge lands.
CREATE TABLE deployments (
 tenant_id text NOT NULL, project_id text NOT NULL,
 gitlab_project_id text NOT NULL CHECK (gitlab_project_id <> ''),
 environment text NOT NULL CHECK (environment <> ''),
 deployment_id text NOT NULL CHECK (deployment_id <> ''),
 version text NOT NULL CHECK (version <> ''),
 commit text NOT NULL CHECK (commit <> ''),
 state text NOT NULL CHECK (state IN ('deployed','rolled_back','unknown')),
 event_time double precision NOT NULL, received_at double precision NOT NULL,
 PRIMARY KEY (tenant_id,project_id,gitlab_project_id,environment,deployment_id)
);
CREATE INDEX deployments_pair_time ON deployments (tenant_id,project_id,gitlab_project_id,environment,event_time,deployment_id);

-- Derived deployment state of one bug in one (gitlab_project_id, environment).
CREATE TABLE bug_deployments (
 tenant_id text NOT NULL, project_id text NOT NULL, bug_id uuid NOT NULL,
 gitlab_project_id text NOT NULL, environment text NOT NULL,
 state text NOT NULL CHECK (state IN ('unknown','not_deployed','deployed','rolled_back')),
 containment text NOT NULL CHECK (containment IN ('contained','not_contained','unchecked')),
 fix_commit text NOT NULL, deployment_id text NOT NULL, version text NOT NULL, commit text NOT NULL,
 event_time double precision NOT NULL, check_method text NOT NULL, reason text,
 contained_merge_commit text, contained_windows jsonb NOT NULL DEFAULT '[]',
 checked_at double precision NOT NULL,
 PRIMARY KEY (tenant_id,project_id,bug_id,gitlab_project_id,environment),
 FOREIGN KEY (tenant_id,project_id,bug_id) REFERENCES bugs(tenant_id,project_id,id)
);
CREATE INDEX bug_deployments_unchecked ON bug_deployments (tenant_id,project_id) WHERE containment='unchecked';

-- Deployment state is derived above and is no longer written as a generic axis row.
ALTER TABLE axes ADD CONSTRAINT axes_deployment_is_derived CHECK (axis <> 'deployment') NOT VALID;
