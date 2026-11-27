DROP TRIGGER status_merge_collapse ON bugs;
DROP TRIGGER status_link_collapse ON confirmed_alert_links;
DROP FUNCTION collapse_status_after_link();
DROP FUNCTION collapse_status_aliases(text,text);
CREATE OR REPLACE FUNCTION queue_status_change() RETURNS trigger LANGUAGE plpgsql AS $$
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

CREATE OR REPLACE FUNCTION queue_supersession_status() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 INSERT INTO status_outbox (tenant_id,project_id,bug_id) VALUES (NEW.tenant_id,NEW.project_id,NEW.id)
 ON CONFLICT (tenant_id,project_id,bug_id) DO UPDATE SET
 revision=status_outbox.revision+1,
 state=CASE WHEN status_outbox.state='idle' THEN 'pending' ELSE status_outbox.state END,
 available_at=CASE WHEN status_outbox.state='idle' THEN now() ELSE status_outbox.available_at END;
 RETURN NEW;
END $$;

DROP FUNCTION status_canonical(text,text,uuid);
ALTER TABLE status_outbox DROP COLUMN retired;
