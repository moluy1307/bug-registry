DO $$ BEGIN
 IF EXISTS (SELECT 1 FROM goclaw_durable_intents) THEN
  RAISE EXCEPTION 'refusing to drop durable GoClaw intents with data';
 END IF;
END $$;
DROP TABLE goclaw_durable_intents;
