CREATE TABLE goclaw_callback_receipts (
 tenant_id text NOT NULL, project_id text NOT NULL, delivery_id uuid NOT NULL,
 call_id uuid NOT NULL, agent_id uuid NOT NULL, bug_id uuid NOT NULL,
 body_sha256 text NOT NULL CHECK (body_sha256 ~ '^[0-9a-f]{64}$'),
 actor text NOT NULL, status text NOT NULL CHECK (status IN ('done','failed')),
 evidence jsonb NOT NULL, received_at double precision NOT NULL,
 PRIMARY KEY (tenant_id,project_id,delivery_id),
 FOREIGN KEY (tenant_id,project_id,bug_id) REFERENCES bugs(tenant_id,project_id,id)
);
