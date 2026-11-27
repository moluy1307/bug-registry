CREATE TABLE gitlab_native_inbox (
 tenant_id text NOT NULL, project_id text NOT NULL, delivery_id text NOT NULL,
 body_hash text NOT NULL, body bytea NOT NULL,
 received_at timestamptz NOT NULL DEFAULT now(), processed_at timestamptz,
 attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0), parked_at timestamptz,
 last_error text, migrated_legacy boolean NOT NULL DEFAULT false,
 PRIMARY KEY (tenant_id,project_id,delivery_id)
);
CREATE INDEX gitlab_native_pending ON gitlab_native_inbox (tenant_id,project_id,received_at)
 WHERE processed_at IS NULL AND parked_at IS NULL;
-- Legacy receipts cannot be distinguished from receipts sent through the old
-- generic raw endpoint. Preserve, but park for authenticated operator review.
INSERT INTO gitlab_native_inbox
 (tenant_id,project_id,delivery_id,body_hash,body,received_at,parked_at,last_error,migrated_legacy)
 SELECT tenant_id,project_id,delivery_id,body_hash,body,
        coalesce(to_timestamp(received_at),now()),now(),'legacy_requires_review',true
 FROM inbox WHERE source='gitlab_native';
