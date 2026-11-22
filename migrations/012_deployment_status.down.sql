-- The earlier key allows one row per deployment id, so keep the successful status (or the latest
-- one) of each id and drop the other status rows.
DELETE FROM deployments d USING (
  SELECT ctid, row_number() OVER (PARTITION BY tenant_id,project_id,gitlab_project_id,environment,deployment_id
    ORDER BY (state = 'deployed') DESC, event_time DESC, native_status) AS n FROM deployments
) ranked WHERE d.ctid = ranked.ctid AND ranked.n > 1;
DROP INDEX deployments_pair_time;
CREATE INDEX deployments_pair_time ON deployments (tenant_id,project_id,gitlab_project_id,environment,event_time,deployment_id);
ALTER TABLE deployments DROP CONSTRAINT deployments_pkey;
ALTER TABLE deployments ADD PRIMARY KEY (tenant_id,project_id,gitlab_project_id,environment,deployment_id);
ALTER TABLE deployments DROP CONSTRAINT deployments_native_status_check;
ALTER TABLE deployments DROP CONSTRAINT deployments_state_check;
ALTER TABLE deployments ADD CONSTRAINT deployments_state_check CHECK (state IN ('deployed','rolled_back','unknown'));
ALTER TABLE deployments DROP COLUMN native_status;
