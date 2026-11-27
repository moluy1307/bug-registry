CREATE TABLE goclaw_submit_claim (
 tenant_id text NOT NULL, project_id text NOT NULL, idempotency_key uuid NOT NULL,
 claimed_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY (tenant_id,project_id,idempotency_key),
 FOREIGN KEY (tenant_id,project_id,idempotency_key) REFERENCES goclaw_durable_intents (tenant_id,project_id,idempotency_key)
);
CREATE TABLE goclaw_investigation_queue (
 tenant_id text NOT NULL, project_id text NOT NULL, bug_id uuid NOT NULL, request_id uuid NOT NULL,
 state text NOT NULL DEFAULT 'pending' CHECK(state IN ('pending','claimed','submitted','uncertain')),
 call_id uuid, created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(tenant_id,project_id,request_id), UNIQUE(tenant_id,project_id,bug_id),
 FOREIGN KEY(tenant_id,project_id,bug_id) REFERENCES bugs(tenant_id,project_id,id)
);
