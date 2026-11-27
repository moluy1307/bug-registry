DROP TRIGGER status_mr_evidence ON merge_requests;
DROP TRIGGER status_pipeline_evidence ON gitlab_pipelines;
DROP FUNCTION queue_pipeline_status();
DROP TRIGGER status_archon_evidence ON archon_runs;
DROP TRIGGER status_bug_mr_evidence ON bug_merge_requests;
DROP TRIGGER status_issue_evidence ON gitlab_issue_links;
DROP FUNCTION queue_direct_evidence_status();
DROP FUNCTION enqueue_evidence_status(text,text,uuid);
