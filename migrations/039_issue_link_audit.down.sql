DO $$ BEGIN
 IF EXISTS (SELECT 1 FROM gitlab_issue_link_audit) THEN
  RAISE EXCEPTION '039 rollback refused: preserve issue link audit first';
 END IF;
END $$;
DROP TABLE gitlab_issue_link_audit;
