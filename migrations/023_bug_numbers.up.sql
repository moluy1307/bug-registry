CREATE TABLE bug_number_counters (
 tenant_id text NOT NULL, project_id text NOT NULL, last_number bigint NOT NULL,
 PRIMARY KEY (tenant_id, project_id)
);
ALTER TABLE bugs ADD COLUMN bug_number bigint;
WITH numbered AS (
 SELECT tenant_id, project_id, id, row_number() OVER (PARTITION BY tenant_id,project_id ORDER BY created_at, (SELECT min(o.received_at) FROM occurrences o WHERE (o.tenant_id,o.project_id,o.bug_id)=(bugs.tenant_id,bugs.project_id,bugs.id)) NULLS LAST, id) AS n FROM bugs
)
UPDATE bugs b SET bug_number=n.n FROM numbered n WHERE (b.tenant_id,b.project_id,b.id)=(n.tenant_id,n.project_id,n.id);
INSERT INTO bug_number_counters SELECT tenant_id,project_id,max(bug_number) FROM bugs GROUP BY tenant_id,project_id;
ALTER TABLE bugs ALTER COLUMN bug_number SET NOT NULL;
ALTER TABLE bugs ADD CONSTRAINT bugs_scope_number_unique UNIQUE (tenant_id,project_id,bug_number);
CREATE FUNCTION assign_bug_number() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 INSERT INTO bug_number_counters VALUES (NEW.tenant_id,NEW.project_id,1)
 ON CONFLICT (tenant_id,project_id) DO UPDATE SET last_number=bug_number_counters.last_number+1
 RETURNING last_number INTO NEW.bug_number;
 RETURN NEW;
END $$;
CREATE TRIGGER bugs_assign_number BEFORE INSERT ON bugs FOR EACH ROW EXECUTE FUNCTION assign_bug_number();
CREATE FUNCTION queue_status_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 INSERT INTO status_outbox (tenant_id,project_id,bug_id) VALUES (NEW.tenant_id,NEW.project_id,NEW.bug_id)
 ON CONFLICT (tenant_id,project_id,bug_id) DO UPDATE SET
 revision=status_outbox.revision+1,
 state=CASE WHEN status_outbox.state='idle' THEN 'pending' ELSE status_outbox.state END,
 available_at=CASE WHEN status_outbox.state='idle' THEN now() ELSE status_outbox.available_at END;
 IF TG_OP = 'UPDATE' AND (OLD.tenant_id,OLD.project_id,OLD.bug_id) IS DISTINCT FROM (NEW.tenant_id,NEW.project_id,NEW.bug_id) THEN
  INSERT INTO status_outbox (tenant_id,project_id,bug_id) VALUES (OLD.tenant_id,OLD.project_id,OLD.bug_id)
  ON CONFLICT (tenant_id,project_id,bug_id) DO UPDATE SET revision=status_outbox.revision+1,
   state=CASE WHEN status_outbox.state='idle' THEN 'pending' ELSE status_outbox.state END,
   available_at=CASE WHEN status_outbox.state='idle' THEN now() ELSE status_outbox.available_at END;
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER status_axis_events AFTER INSERT ON axis_events FOR EACH ROW EXECUTE FUNCTION queue_status_change();
CREATE TRIGGER status_axes AFTER INSERT OR UPDATE ON axes FOR EACH ROW EXECUTE FUNCTION queue_status_change();
CREATE TRIGGER status_bindings AFTER INSERT OR UPDATE ON message_bindings FOR EACH ROW EXECUTE FUNCTION queue_status_change();
CREATE TRIGGER status_occurrences AFTER INSERT OR UPDATE ON occurrences FOR EACH ROW EXECUTE FUNCTION queue_status_change();
CREATE TRIGGER status_deployments AFTER INSERT OR UPDATE ON bug_deployments FOR EACH ROW EXECUTE FUNCTION queue_status_change();
CREATE TRIGGER status_candidates AFTER INSERT OR UPDATE ON candidates FOR EACH ROW EXECUTE FUNCTION queue_status_change();
