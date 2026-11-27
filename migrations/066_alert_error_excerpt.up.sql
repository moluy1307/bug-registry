-- Opt-in, bounded/redacted presentation excerpt. Raw Graylog messages are not stored.
CREATE TABLE alert_error_excerpt (
 tenant_id text NOT NULL, project_id text NOT NULL, occurrence_id uuid NOT NULL,
 excerpt text NOT NULL CHECK (octet_length(excerpt) BETWEEN 1 AND 4096),
 captured_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY (tenant_id,project_id,occurrence_id),
 FOREIGN KEY (tenant_id,project_id,occurrence_id) REFERENCES occurrences(tenant_id,project_id,id)
);
