DO $$ BEGIN
 IF EXISTS (SELECT 1 FROM mcp_observation_inbox) THEN
  RAISE EXCEPTION 'archive MCP observation inbox before rollback';
 END IF;
END $$;
DROP TABLE mcp_observation_inbox;
