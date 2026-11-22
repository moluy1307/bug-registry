-- The older schema has no pending mark. A kept row that waits for a recheck goes back to the
-- older deferred form (unknown, unchecked, 'recheck deferred', no windows), which the older
-- scheduled recheck settles; leaving it as is would hide it from that job.
UPDATE bug_deployments SET state = 'unknown', containment = 'unchecked', reason = 'recheck deferred',
 contained_merge_commit = NULL, contained_windows = '[]'
 WHERE recheck_pending AND containment <> 'unchecked';
DROP INDEX bug_deployments_needs_recheck;
ALTER TABLE bug_deployments DROP CONSTRAINT bug_deployments_unchecked_since_check;
ALTER TABLE bug_deployments DROP COLUMN unchecked_since;
ALTER TABLE bug_deployments DROP COLUMN recheck_pending;
CREATE INDEX bug_deployments_unchecked ON bug_deployments (tenant_id,project_id) WHERE containment='unchecked';
