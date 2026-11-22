CREATE TABLE inbox (
 tenant_id text NOT NULL, project_id text NOT NULL, source text NOT NULL, delivery_id text NOT NULL,
 body_hash text NOT NULL, body bytea NOT NULL, result jsonb, PRIMARY KEY(tenant_id,project_id,source,delivery_id)
);
