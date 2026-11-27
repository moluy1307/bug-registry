CREATE TABLE gitlab_native_requeue_audit (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 tenant_id text NOT NULL, project_id text NOT NULL, delivery_id text NOT NULL,
 actor text NOT NULL, reason text NOT NULL, occurred_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX gitlab_native_requeue_scope ON gitlab_native_requeue_audit (tenant_id,project_id,delivery_id,occurred_at);
