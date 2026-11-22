CREATE TABLE glitchtip_rejections (
    tenant_id text NOT NULL, project_id text NOT NULL, organization text NOT NULL,
    issue_id text NOT NULL, event_id text NOT NULL, reason text NOT NULL,
    rejected_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, project_id, organization, issue_id, event_id)
);
