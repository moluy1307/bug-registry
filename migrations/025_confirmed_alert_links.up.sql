CREATE TABLE confirmed_alert_links (
 tenant_id text NOT NULL, project_id text NOT NULL, occurrence_id uuid NOT NULL, bug_id uuid NOT NULL,
 actor text NOT NULL, confirmed_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY (tenant_id,project_id,occurrence_id),
 FOREIGN KEY (tenant_id,project_id,occurrence_id) REFERENCES occurrences(tenant_id,project_id,id),
 FOREIGN KEY (tenant_id,project_id,bug_id) REFERENCES bugs(tenant_id,project_id,id)
);
CREATE TRIGGER status_confirmed_alert_links AFTER INSERT ON confirmed_alert_links FOR EACH ROW EXECUTE FUNCTION queue_status_change();
