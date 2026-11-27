CREATE FUNCTION queue_supersession_status() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 INSERT INTO status_outbox (tenant_id,project_id,bug_id) VALUES (NEW.tenant_id,NEW.project_id,NEW.id)
 ON CONFLICT (tenant_id,project_id,bug_id) DO UPDATE SET
 revision=status_outbox.revision+1,
 state=CASE WHEN status_outbox.state='idle' THEN 'pending' ELSE status_outbox.state END,
 available_at=CASE WHEN status_outbox.state='idle' THEN now() ELSE status_outbox.available_at END;
 RETURN NEW;
END $$;
CREATE TRIGGER status_supersession AFTER UPDATE OF superseded_by ON bugs FOR EACH ROW
 WHEN (OLD.superseded_by IS DISTINCT FROM NEW.superseded_by) EXECUTE FUNCTION queue_supersession_status();
