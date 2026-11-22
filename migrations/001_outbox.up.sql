CREATE TABLE outbox (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 tenant_id text NOT NULL, project_id text NOT NULL,
 delivery_key text NOT NULL UNIQUE, url text NOT NULL, payload jsonb NOT NULL,
 available_at timestamptz NOT NULL DEFAULT now(), lease_owner text, lease_until timestamptz,
 generation bigint NOT NULL DEFAULT 0, attempts integer NOT NULL DEFAULT 0, delivered_at timestamptz
);
CREATE INDEX outbox_pending ON outbox (tenant_id,project_id,available_at,id) WHERE delivered_at IS NULL;
CREATE TABLE dead_letters (
 id bigint PRIMARY KEY, tenant_id text NOT NULL, project_id text NOT NULL,
 delivery_key text NOT NULL, url text NOT NULL, payload jsonb NOT NULL,
 attempts integer NOT NULL, failed_at timestamptz NOT NULL DEFAULT now()
);
