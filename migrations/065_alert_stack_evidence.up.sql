-- Opt-in bounded code locations only; not full raw log or stack arguments.
CREATE TABLE alert_stack_evidence (
 tenant_id text NOT NULL, project_id text NOT NULL, occurrence_id uuid NOT NULL,
 frames jsonb NOT NULL CHECK (jsonb_typeof(frames)='array' AND jsonb_array_length(frames)<=10),
 captured_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY(tenant_id,project_id,occurrence_id),
 FOREIGN KEY(tenant_id,project_id,occurrence_id) REFERENCES occurrences(tenant_id,project_id,id)
);
