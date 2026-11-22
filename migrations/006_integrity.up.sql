ALTER TABLE bugs ADD COLUMN created_at timestamptz NOT NULL DEFAULT now();
CREATE UNIQUE INDEX candidates_one_confirmation ON candidates (tenant_id,project_id,occurrence_id) WHERE decision='confirm';
ALTER TABLE inbox ADD COLUMN processed_at timestamptz;
