DO $$ BEGIN
 IF EXISTS (SELECT 1 FROM gitlab_issue_link_audit WHERE channel_id IS NOT NULL) THEN
  RAISE EXCEPTION '040 rollback refused: preserve issue-link message evidence first';
 END IF;
END $$;
ALTER TABLE gitlab_issue_link_audit DROP CONSTRAINT issue_link_message_pair;
ALTER TABLE gitlab_issue_link_audit DROP COLUMN buzz_event_id;
ALTER TABLE gitlab_issue_link_audit DROP COLUMN channel_id;
