CREATE TABLE mcp_observation_inbox (
 tenant_id text NOT NULL, project_id text NOT NULL, source_tenant uuid NOT NULL,
 webhook_id uuid NOT NULL, call_id uuid NOT NULL, agent_id uuid NOT NULL,
 server_id uuid NOT NULL, tool_call_id text NOT NULL CHECK(length(tool_call_id) BETWEEN 1 AND 200),
 gitlab_project_id bigint NOT NULL CHECK(gitlab_project_id>0), issue_iid bigint NOT NULL CHECK(issue_iid>0),
 body_sha256 text NOT NULL, received_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY (tenant_id,project_id,source_tenant,call_id,server_id,tool_call_id)
);
