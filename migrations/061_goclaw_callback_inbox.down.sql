DO $$ BEGIN
 IF EXISTS (SELECT 1 FROM goclaw_callback_inbox) THEN RAISE EXCEPTION 'Cannot discard GoClaw callback evidence'; END IF;
END $$;
DROP TABLE goclaw_callback_inbox;
