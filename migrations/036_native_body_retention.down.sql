-- The timestamp cannot recover payload bytes; restoring a backup is required.
ALTER TABLE gitlab_native_inbox DROP COLUMN body_redacted_at;
