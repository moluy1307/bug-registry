CREATE TABLE gitlab_issue_link_audit (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 tenant_id text NOT NULL, project_id text NOT NULL, gitlab_project_id text NOT NULL,
 issue_iid text NOT NULL, bug_id uuid NOT NULL, actor text NOT NULL,
 evidence text NOT NULL, occurred_at timestamptz NOT NULL DEFAULT now(),
 FOREIGN KEY (tenant_id,project_id,bug_id) REFERENCES bugs(tenant_id,project_id,id)
);
CREATE INDEX gitlab_issue_link_audit_scope ON gitlab_issue_link_audit (tenant_id,project_id,bug_id,occurred_at);
