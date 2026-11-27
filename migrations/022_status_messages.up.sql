CREATE TABLE status_outbox (
 tenant_id text NOT NULL, project_id text NOT NULL, bug_id uuid NOT NULL,
 revision bigint NOT NULL DEFAULT 1, delivered_revision bigint NOT NULL DEFAULT 0,
 state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','idle','dead_letter')),
 available_at timestamptz NOT NULL DEFAULT now(), attempts integer NOT NULL DEFAULT 0,
 lease_owner text, lease_until timestamptz, generation bigint NOT NULL DEFAULT 0,
 channel_id text, root_id text, event_id text, signed_event bytea,
 prepared_hash text, delivered_hash text, last_sent_at timestamptz,
 PRIMARY KEY (tenant_id,project_id,bug_id),
 FOREIGN KEY (tenant_id,project_id,bug_id) REFERENCES bugs(tenant_id,project_id,id)
);
CREATE INDEX status_outbox_pending ON status_outbox (tenant_id,project_id,available_at) WHERE state='pending';
