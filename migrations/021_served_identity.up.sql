-- NIP-98 replay keys of the served verifier, keyed (origin, pubkey, event_id). Rows past expires_at
-- are removed by a bounded purge.
CREATE TABLE nip98_replay (
 origin text NOT NULL, pubkey text NOT NULL, event_id text NOT NULL, expires_at double precision NOT NULL,
 PRIMARY KEY (origin, pubkey, event_id)
);
CREATE INDEX nip98_replay_expiry ON nip98_replay (expires_at);

-- Receipt of a contract webhook delivery. status is NULL on rows of the raw (non-contract) path.
ALTER TABLE inbox
 ADD COLUMN receipt_id text,
 ADD COLUMN status text CHECK (status IN ('processed','duplicate','dead_letter','quarantined')),
 ADD COLUMN kind text,
 ADD COLUMN reason text,
 ADD COLUMN event_time_delta_s bigint,
 ADD COLUMN identity_hash text,
 ADD COLUMN content_hash text,
 ADD COLUMN received_at double precision;
CREATE UNIQUE INDEX inbox_receipt ON inbox (receipt_id) WHERE receipt_id IS NOT NULL;
CREATE INDEX inbox_status ON inbox (tenant_id, project_id, status) WHERE status IN ('dead_letter','quarantined');

-- One semantic identity per scoped source and kind. The first receipt owns it; a later delivery with
-- the same content is a duplicate of it, with other content it is quarantined.
CREATE TABLE inbox_identities (
 tenant_id text NOT NULL, project_id text NOT NULL, source text NOT NULL, kind text NOT NULL, identity_hash text NOT NULL,
 receipt_id text NOT NULL, content_hash text NOT NULL, received_at double precision NOT NULL, retain_until double precision,
 PRIMARY KEY (tenant_id, project_id, source, kind, identity_hash)
);

-- Idempotency keys of human writes, scoped by principal and subject (occurrence or bug).
CREATE TABLE idempotency_keys (
 tenant_id text NOT NULL, project_id text NOT NULL, principal text NOT NULL, route text NOT NULL, subject text NOT NULL,
 idempotency_key text NOT NULL, body_hash text NOT NULL, response jsonb NOT NULL, created_at double precision NOT NULL,
 PRIMARY KEY (tenant_id, project_id, principal, route, subject, idempotency_key)
);

-- Receive-time order of human axis observations.
CREATE SEQUENCE human_observation_seq;
