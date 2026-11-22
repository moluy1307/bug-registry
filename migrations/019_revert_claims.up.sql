ALTER TABLE merge_requests ADD COLUMN squash_commit text;
CREATE TABLE revert_claims (
 tenant_id text NOT NULL, project_id text NOT NULL, gitlab_project_id text NOT NULL,
 revert_mr_id text NOT NULL, reverted_prefix text NOT NULL, revert_commit text NOT NULL,
 event_time double precision NOT NULL, delivery text NOT NULL,
 resolved_mr_id text,
 PRIMARY KEY (tenant_id,project_id,gitlab_project_id,revert_mr_id,revert_commit)
);
