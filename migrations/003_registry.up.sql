CREATE TABLE bugs (
 tenant_id text NOT NULL, project_id text NOT NULL, id uuid NOT NULL, signature text NOT NULL, superseded_by uuid,
 PRIMARY KEY (tenant_id,project_id,id)
);
CREATE TABLE occurrences (
 tenant_id text NOT NULL, project_id text NOT NULL, id uuid NOT NULL, bug_id uuid NOT NULL,
 source text NOT NULL, occurrence_key text NOT NULL, signature text NOT NULL, received_at double precision NOT NULL DEFAULT extract(epoch from now()),
 PRIMARY KEY(tenant_id,project_id,id), UNIQUE(tenant_id,project_id,source,occurrence_key),
 FOREIGN KEY(tenant_id,project_id,bug_id) REFERENCES bugs(tenant_id,project_id,id)
);
CREATE TABLE candidates (
 tenant_id text NOT NULL, project_id text NOT NULL, occurrence_id uuid NOT NULL, bug_id uuid NOT NULL,
 score real NOT NULL, reason text NOT NULL, decision text, evidence jsonb, actor text,
 PRIMARY KEY(tenant_id,project_id,occurrence_id,bug_id),
 FOREIGN KEY(tenant_id,project_id,occurrence_id) REFERENCES occurrences(tenant_id,project_id,id),
 FOREIGN KEY(tenant_id,project_id,bug_id) REFERENCES bugs(tenant_id,project_id,id)
);
