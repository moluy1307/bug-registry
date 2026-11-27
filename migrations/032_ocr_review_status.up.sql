CREATE TABLE ocr_review_status (
 tenant_id text NOT NULL, project_id text NOT NULL, gitlab_project_id text NOT NULL, mr_id text NOT NULL,
 state text NOT NULL CHECK (state IN ('running','completed','failed','unknown')),
 head_sha text, status_id bigint, author_id bigint NOT NULL CHECK (author_id > 0),
 source text NOT NULL CHECK (source = 'gitlab_commit_status'),
 observed_at double precision NOT NULL, fresh_until double precision NOT NULL,
 PRIMARY KEY (tenant_id,project_id,gitlab_project_id,mr_id),
 FOREIGN KEY (tenant_id,project_id,gitlab_project_id,mr_id)
   REFERENCES merge_requests(tenant_id,project_id,gitlab_project_id,mr_id)
);
