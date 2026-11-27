CREATE TABLE issue_claim_release_audit (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 tenant_id text NOT NULL, project_id text NOT NULL, bug_id uuid NOT NULL,
 claim_id uuid NOT NULL, run_id uuid NOT NULL, actor text NOT NULL,
 reason text NOT NULL, run_state text NOT NULL CHECK (run_state='failed'),
 released_at timestamptz NOT NULL DEFAULT now(),
 UNIQUE (tenant_id,project_id,claim_id),
 FOREIGN KEY (tenant_id,project_id,bug_id) REFERENCES bugs(tenant_id,project_id,id)
);
