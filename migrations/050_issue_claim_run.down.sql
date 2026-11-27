DO $$ BEGIN
 IF EXISTS (SELECT 1 FROM issue_dispatch_claims WHERE run_observed_at IS NOT NULL) THEN
  RAISE EXCEPTION 'archive run observations before rollback';
 END IF;
END $$;
ALTER TABLE issue_dispatch_claims DROP COLUMN run_observed_at;
ALTER TABLE issue_dispatch_claims DROP COLUMN run_state;
