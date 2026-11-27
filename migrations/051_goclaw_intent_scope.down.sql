DO $$ BEGIN
 IF EXISTS (SELECT 1 FROM goclaw_intent_scopes) THEN
  RAISE EXCEPTION 'archive intent scopes before rollback';
 END IF;
END $$;
DROP TABLE goclaw_intent_scopes;
