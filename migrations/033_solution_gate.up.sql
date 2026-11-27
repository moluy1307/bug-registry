CREATE TABLE solution_gate_current (
 tenant_id text NOT NULL, project_id text NOT NULL, bug_id uuid NOT NULL,
 revision bigint NOT NULL CHECK (revision > 0), solution_sha256 text NOT NULL CHECK (solution_sha256 ~ '^[0-9a-f]{64}$'),
 state text NOT NULL CHECK (state IN ('proposed','verified')), updated_at double precision NOT NULL,
 PRIMARY KEY (tenant_id,project_id,bug_id),
 FOREIGN KEY (tenant_id,project_id,bug_id) REFERENCES bugs(tenant_id,project_id,id)
);
CREATE TABLE solution_gate_events (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 tenant_id text NOT NULL, project_id text NOT NULL, bug_id uuid NOT NULL,
 revision bigint NOT NULL, solution_sha256 text NOT NULL,
 action text NOT NULL CHECK (action IN ('proposed','verified','dispatch')),
 actor text NOT NULL, evidence jsonb NOT NULL, occurred_at double precision NOT NULL,
 FOREIGN KEY (tenant_id,project_id,bug_id) REFERENCES bugs(tenant_id,project_id,id)
);
CREATE INDEX solution_gate_events_scope ON solution_gate_events (tenant_id,project_id,bug_id,id);
ALTER TABLE archon_runs ADD COLUMN solution_revision bigint;
ALTER TABLE archon_runs ADD COLUMN solution_sha256 text;
