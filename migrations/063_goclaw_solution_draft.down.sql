DO $$ BEGIN
 IF EXISTS (SELECT 1 FROM goclaw_solution_draft) THEN RAISE EXCEPTION 'Cannot discard GoClaw drafts'; END IF;
END $$;
DROP TABLE goclaw_solution_draft;
