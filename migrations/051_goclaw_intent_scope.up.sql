-- Scope evidence is a point-in-time authorization, not a durable permission.
CREATE TABLE goclaw_intent_scopes (
 tenant_id text NOT NULL, project_id text NOT NULL, idempotency_key uuid NOT NULL,
 actor text NOT NULL CHECK (length(actor) BETWEEN 1 AND 200),
 channel_id text NOT NULL CHECK (length(channel_id) BETWEEN 1 AND 200),
 buzz_event_id text NOT NULL CHECK (length(buzz_event_id) BETWEEN 1 AND 200),
 gitlab_project_id text NOT NULL CHECK (length(gitlab_project_id) BETWEEN 1 AND 200),
 recorded_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY (tenant_id,project_id,idempotency_key),
 FOREIGN KEY (tenant_id,project_id,idempotency_key)
  REFERENCES goclaw_durable_intents (tenant_id,project_id,idempotency_key)
);
