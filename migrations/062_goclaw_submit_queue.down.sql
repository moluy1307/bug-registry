DO $$ BEGIN
 IF EXISTS (SELECT 1 FROM goclaw_submit_claim) OR EXISTS (SELECT 1 FROM goclaw_investigation_queue) THEN
  RAISE EXCEPTION 'Cannot discard GoClaw submission evidence';
 END IF;
END $$;
DROP TABLE goclaw_investigation_queue;
DROP TABLE goclaw_submit_claim;
