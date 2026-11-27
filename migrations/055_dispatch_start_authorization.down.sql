DO $$ BEGIN
 IF EXISTS (SELECT 1 FROM issue_dispatch_claims WHERE start_authorized_at IS NOT NULL) THEN
   RAISE EXCEPTION 'Cannot remove consumed start authorizations';
 END IF;
END $$;
ALTER TABLE issue_dispatch_claims DROP COLUMN start_authorized_at;
