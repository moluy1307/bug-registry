ALTER TABLE gitlab_issue_link_audit ADD COLUMN channel_id text;
ALTER TABLE gitlab_issue_link_audit ADD COLUMN buzz_event_id text;
ALTER TABLE gitlab_issue_link_audit ADD CONSTRAINT issue_link_message_pair
 CHECK ((channel_id IS NULL) = (buzz_event_id IS NULL));
