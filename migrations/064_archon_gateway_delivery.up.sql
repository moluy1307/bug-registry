CREATE TABLE archon_gateway_delivery (
 tenant_id text NOT NULL, project_id text NOT NULL, claim_id uuid NOT NULL, run_id uuid NOT NULL,
 solution_sha256 text NOT NULL CHECK (solution_sha256 ~ '^[0-9a-f]{64}$'),
 state text NOT NULL DEFAULT 'start_unknown' CHECK (state IN ('start_unknown','observed')),
 claimed_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY (tenant_id,project_id,claim_id), UNIQUE (tenant_id,project_id,run_id)
);
