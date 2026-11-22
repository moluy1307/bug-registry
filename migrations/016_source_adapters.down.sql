DROP TABLE archon_runs;
DROP TABLE gitlab_pipelines;
DROP TABLE gitlab_issue_links;
DROP INDEX occurrences_group;
ALTER TABLE occurrences DROP COLUMN group_key;
