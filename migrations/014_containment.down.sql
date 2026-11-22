-- Back to the single fix commit model. Derived rows return to the older vocabulary and are left
-- marked for the older scheduled recheck, which rebuilds them from the code_change axis; the
-- linked merge requests, ancestry facts and job history of the newer model are dropped.
ALTER TABLE bug_deployments DROP CONSTRAINT bug_deployments_unchecked_since_check;
ALTER TABLE bug_deployments DROP CONSTRAINT bug_deployments_reason_check;
ALTER TABLE bug_deployments DROP CONSTRAINT bug_deployments_containment_check;
DELETE FROM bug_deployments d WHERE NOT EXISTS (
 SELECT 1 FROM axes a WHERE a.tenant_id=d.tenant_id AND a.project_id=d.project_id AND a.bug_id=d.bug_id
  AND a.axis='code_change' AND a.environment='' AND a.state='merged'
  AND a.details->>'gitlab_project_id'=d.gitlab_project_id AND coalesce(a.details->>'commit','')<>'');
UPDATE bug_deployments d SET
 fix_commit = (SELECT a.details->>'commit' FROM axes a WHERE a.tenant_id=d.tenant_id AND a.project_id=d.project_id AND a.bug_id=d.bug_id
  AND a.axis='code_change' AND a.environment='' AND a.state='merged'),
 state = 'unknown', containment = 'unchecked', reason = 'recheck deferred',
 contained_merge_commit = NULL, contained_windows = '[]',
 recheck_pending = true, unchecked_since = coalesce(unchecked_since, extract(epoch from now()));
ALTER TABLE bug_deployments ALTER COLUMN fix_commit SET NOT NULL;
ALTER TABLE bug_deployments DROP COLUMN fresh_until;
ALTER TABLE bug_deployments DROP COLUMN evaluated_at;
ALTER TABLE bug_deployments DROP COLUMN contained_revert_commit;
ALTER TABLE bug_deployments ADD CONSTRAINT bug_deployments_containment_check CHECK (containment IN ('contained','not_contained','unchecked'));
ALTER TABLE bug_deployments ADD CONSTRAINT bug_deployments_unchecked_since_check
 CHECK ((unchecked_since IS NULL) = (containment <> 'unchecked' AND NOT recheck_pending));
DROP TABLE containment_fanouts;
DROP TABLE containment_jobs;
DROP SEQUENCE containment_fence_seq;
DROP TABLE deployment_pairs;
DROP TABLE ancestry_facts;
DROP TABLE mr_audit;
DROP TABLE bug_merge_requests;
DROP TABLE mr_merge_times;
DROP TABLE merge_request_events;
DROP TABLE merge_requests;
ALTER TABLE bugs DROP COLUMN revision;
