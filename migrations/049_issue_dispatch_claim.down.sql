DO $$ BEGIN
 IF EXISTS (SELECT 1 FROM issue_dispatch_claims) THEN
  RAISE EXCEPTION 'archive or resolve dispatch claims before rollback';
 END IF;
END $$;
DROP TABLE issue_dispatch_claims;
