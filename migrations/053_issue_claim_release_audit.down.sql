DO $$ BEGIN
 IF EXISTS (SELECT 1 FROM issue_claim_release_audit) THEN
  RAISE EXCEPTION 'archive claim release audit before rollback';
 END IF;
END $$;
DROP TABLE issue_claim_release_audit;
