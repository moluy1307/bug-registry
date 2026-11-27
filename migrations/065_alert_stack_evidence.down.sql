DO $$ BEGIN
 IF EXISTS (SELECT 1 FROM alert_stack_evidence) THEN RAISE EXCEPTION 'Cannot discard alert stack evidence'; END IF;
END $$;
DROP TABLE alert_stack_evidence;
