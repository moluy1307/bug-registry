-- Internal correlation only; creation must be separately authorized by a caller.
CREATE TABLE goclaw_durable_intents (
 tenant_id text NOT NULL, project_id text NOT NULL, idempotency_key uuid NOT NULL,
 bug_id uuid NOT NULL, agent_id uuid NOT NULL, request_sha256 text NOT NULL
   CHECK (request_sha256 ~ '^[0-9a-f]{64}$'),
 call_id uuid, created_at timestamptz NOT NULL DEFAULT now(), bound_at timestamptz,
 PRIMARY KEY (tenant_id,project_id,idempotency_key),
 FOREIGN KEY (tenant_id,project_id,bug_id) REFERENCES bugs(tenant_id,project_id,id),
 CHECK ((call_id IS NULL) = (bound_at IS NULL))
);
CREATE UNIQUE INDEX goclaw_intent_call_unique ON goclaw_durable_intents (call_id) WHERE call_id IS NOT NULL;
