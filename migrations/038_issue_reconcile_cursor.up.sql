CREATE TABLE gitlab_issue_reconcile_cursor (
 tenant_id text NOT NULL, project_id text NOT NULL, gitlab_project_id text NOT NULL,
 issue_iid text NOT NULL DEFAULT '', updated_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY (tenant_id,project_id,gitlab_project_id)
);
