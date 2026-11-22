CREATE TABLE axes (
 tenant_id text NOT NULL, project_id text NOT NULL, bug_id uuid NOT NULL, axis text NOT NULL,
 environment text NOT NULL DEFAULT '', state text NOT NULL, source text NOT NULL,
 observed_at double precision NOT NULL, sequence bigint NOT NULL, details jsonb NOT NULL,
 PRIMARY KEY(tenant_id,project_id,bug_id,axis,environment),
 FOREIGN KEY(tenant_id,project_id,bug_id) REFERENCES bugs(tenant_id,project_id,id)
);
