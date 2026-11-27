CREATE TABLE goclaw_callback_inbox (
 tenant_id text NOT NULL, project_id text NOT NULL, delivery_id uuid NOT NULL,
 call_id uuid NOT NULL, agent_id uuid NOT NULL, claimed_bug_id uuid NOT NULL,
 body_sha256 text NOT NULL CHECK (body_sha256 ~ '^[0-9a-f]{64}$'),
 callback_status text NOT NULL CHECK (callback_status IN ('done','failed')),
 evidence jsonb NOT NULL, state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','matched','rejected')),
 received_at timestamptz NOT NULL DEFAULT now(), reconciled_at timestamptz,
 PRIMARY KEY (tenant_id,project_id,delivery_id), UNIQUE (tenant_id,project_id,call_id)
);
CREATE INDEX goclaw_callback_pending ON goclaw_callback_inbox(tenant_id,project_id,received_at) WHERE state='pending';
