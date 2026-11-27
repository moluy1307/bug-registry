CREATE TABLE issue_dispatch_claims (
 tenant_id text NOT NULL, project_id text NOT NULL, bug_id uuid NOT NULL,
 claim_id uuid NOT NULL, gitlab_project_id text NOT NULL, issue_iid text NOT NULL,
 delivery_id text NOT NULL, created_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY (tenant_id,project_id,bug_id), UNIQUE (claim_id),
 FOREIGN KEY (tenant_id,project_id,bug_id) REFERENCES bugs (tenant_id,project_id,id)
);
