CREATE TABLE axis_events (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 tenant_id text NOT NULL, project_id text NOT NULL, bug_id uuid NOT NULL,
 axis text NOT NULL, environment text NOT NULL, state text NOT NULL, source text NOT NULL,
 observed_at double precision NOT NULL, received_at double precision NOT NULL,
 sequence bigint NOT NULL, details jsonb NOT NULL, outcome text NOT NULL, delta_s double precision,
 FOREIGN KEY (tenant_id,project_id,bug_id) REFERENCES bugs(tenant_id,project_id,id)
);
