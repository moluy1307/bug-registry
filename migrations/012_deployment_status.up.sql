-- GitLab sends one hook per status change of a deployment (created, running, then success or
-- failed), so one deployment id has one row per (state, native status). A rewrite of the content
-- under the same identity is still a conflict. Only native success maps to state deployed.
ALTER TABLE deployments ADD COLUMN native_status text;
UPDATE deployments SET native_status = CASE WHEN state = 'deployed' THEN 'success' ELSE 'unknown' END;
UPDATE deployments SET state = 'unknown' WHERE state = 'rolled_back';
ALTER TABLE deployments ALTER COLUMN native_status SET NOT NULL;
ALTER TABLE deployments DROP CONSTRAINT deployments_state_check;
ALTER TABLE deployments ADD CONSTRAINT deployments_state_check CHECK (state IN ('deployed','unknown'));
ALTER TABLE deployments ADD CONSTRAINT deployments_native_status_check CHECK (native_status <> '' AND (state = 'deployed') = (native_status = 'success'));
ALTER TABLE deployments DROP CONSTRAINT deployments_pkey;
ALTER TABLE deployments ADD PRIMARY KEY (tenant_id,project_id,gitlab_project_id,deployment_id,state,native_status);
-- GitLab deployment ids are integers: order numeric ids by length first so '9' sorts before '10'.
DROP INDEX deployments_pair_time;
CREATE INDEX deployments_pair_time ON deployments (tenant_id,project_id,gitlab_project_id,environment,event_time,length(deployment_id),deployment_id) WHERE state = 'deployed';
