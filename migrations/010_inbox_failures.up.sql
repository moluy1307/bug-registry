ALTER TABLE inbox ADD COLUMN attempts integer NOT NULL DEFAULT 0;
ALTER TABLE inbox ADD COLUMN last_error text;
ALTER TABLE inbox ADD COLUMN parked_at timestamptz;
