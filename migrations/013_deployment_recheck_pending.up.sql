-- A bug past the recheck bound keeps its derived row and is only marked pending, so a known
-- state and its contained windows are not replaced by unknown on every unrelated deploy.
-- unchecked_since is when the row first needed a recheck (unchecked or pending); it is kept
-- across failed rechecks and cleared once a check settles the row, so the age gauge grows
-- while a compare outage lasts instead of restarting at every attempt.
ALTER TABLE bug_deployments ADD COLUMN recheck_pending boolean NOT NULL DEFAULT false;
ALTER TABLE bug_deployments ADD COLUMN unchecked_since double precision;
UPDATE bug_deployments SET recheck_pending = coalesce(reason = 'recheck deferred', false), unchecked_since = checked_at
 WHERE containment = 'unchecked';
ALTER TABLE bug_deployments ADD CONSTRAINT bug_deployments_unchecked_since_check
 CHECK ((unchecked_since IS NULL) = (containment <> 'unchecked' AND NOT recheck_pending));
DROP INDEX bug_deployments_unchecked;
CREATE INDEX bug_deployments_needs_recheck ON bug_deployments (tenant_id,project_id,unchecked_since) WHERE unchecked_since IS NOT NULL;
