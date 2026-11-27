-- Display text belongs to one alert occurrence. It is exposed only through a
-- channel binding for that same alert, not through every channel of a bug.
CREATE TABLE alert_display_evidence (
 tenant_id text NOT NULL, project_id text NOT NULL, occurrence_id uuid NOT NULL,
 title text NOT NULL CHECK (char_length(title) <= 240),
 graylog_index text, graylog_message_id text,
 observed_at double precision NOT NULL,
 PRIMARY KEY (tenant_id,project_id,occurrence_id),
 FOREIGN KEY (tenant_id,project_id,occurrence_id) REFERENCES occurrences(tenant_id,project_id,id)
);
