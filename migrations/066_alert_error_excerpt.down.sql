DO $$ BEGIN
 IF EXISTS (SELECT 1 FROM alert_error_excerpt) THEN
  RAISE EXCEPTION 'Cannot discard alert error excerpts';
 END IF;
END $$;
DROP TABLE alert_error_excerpt;
