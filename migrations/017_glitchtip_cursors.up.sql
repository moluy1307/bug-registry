CREATE TABLE glitchtip_cursors (
    tenant_id text NOT NULL, project_id text NOT NULL, organization text NOT NULL,
    project_filter text NOT NULL, resource text NOT NULL, cursor text NOT NULL,
    PRIMARY KEY (tenant_id,project_id,organization,project_filter,resource)
);
