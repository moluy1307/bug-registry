ALTER TABLE inbox DROP COLUMN processed_at;
DROP INDEX candidates_one_confirmation;
ALTER TABLE bugs DROP COLUMN created_at;
