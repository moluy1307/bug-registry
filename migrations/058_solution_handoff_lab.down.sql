DO $$ BEGIN
 IF EXISTS (SELECT 1 FROM issue_dispatch_claims WHERE solution_revision IS NOT NULL) THEN
  RAISE EXCEPTION 'Cannot remove handoff evidence';
 END IF;
END $$;
ALTER TABLE issue_dispatch_claims DROP CONSTRAINT solution_handoff_lab_pair;
ALTER TABLE issue_dispatch_claims DROP COLUMN solution_revision;
ALTER TABLE issue_dispatch_claims DROP COLUMN solution_sha256;
