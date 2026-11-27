-- Sensitive untrusted AI content; access requires dedicated database policy.
CREATE TABLE goclaw_solution_draft (
 tenant_id text NOT NULL, project_id text NOT NULL, delivery_id uuid NOT NULL,
 solution text NOT NULL CHECK (octet_length(solution) BETWEEN 1 AND 8192),
 solution_sha256 text NOT NULL CHECK (solution_sha256 ~ '^[0-9a-f]{64}$'),
 state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','proposed','rejected')),
 revision bigint, created_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY (tenant_id,project_id,delivery_id),
 FOREIGN KEY (tenant_id,project_id,delivery_id) REFERENCES goclaw_callback_inbox(tenant_id,project_id,delivery_id)
);
