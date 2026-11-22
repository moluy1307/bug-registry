-- A Buzz channel belongs to exactly one tenant/project. The registry resolves scope from it on the
-- server, never from the client.
CREATE TABLE channel_scopes (
 channel_id text PRIMARY KEY CHECK (channel_id <> ''),
 tenant_id text NOT NULL CHECK (tenant_id <> ''), project_id text NOT NULL CHECK (project_id <> ''),
 created_at double precision NOT NULL,
 UNIQUE (channel_id,tenant_id,project_id)
);
-- Which Buzz message shows which bug. A bug is readable only by a current member of a channel it is
-- bound to; an unbound bug is readable by nobody.
CREATE TABLE message_bindings (
 tenant_id text NOT NULL, project_id text NOT NULL,
 channel_id text NOT NULL CHECK (channel_id <> ''), buzz_event_id text NOT NULL CHECK (buzz_event_id <> ''),
 bug_id uuid NOT NULL, alert_event_id text NOT NULL CHECK (alert_event_id <> ''),
 event_time double precision NOT NULL, received_at double precision NOT NULL,
 PRIMARY KEY (tenant_id,project_id,channel_id,buzz_event_id,bug_id),
 FOREIGN KEY (tenant_id,project_id,bug_id) REFERENCES bugs(tenant_id,project_id,id),
 -- The binding's scope must be the channel's scope.
 FOREIGN KEY (channel_id,tenant_id,project_id) REFERENCES channel_scopes(channel_id,tenant_id,project_id)
);
CREATE INDEX message_bindings_bug ON message_bindings (tenant_id,project_id,bug_id,channel_id);
