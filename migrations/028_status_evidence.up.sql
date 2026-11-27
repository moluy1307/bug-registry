-- Refresh the same thread when persisted source evidence changes. The outbox write
-- shares the evidence transaction, so a rollback never publishes a phantom update.
CREATE FUNCTION enqueue_evidence_status(t text, p text, b uuid) RETURNS void LANGUAGE plpgsql AS $$
DECLARE target uuid;
BEGIN
 target := status_canonical(t,p,b);
 IF target IS NULL THEN RETURN; END IF;
 INSERT INTO status_outbox (tenant_id,project_id,bug_id) VALUES (t,p,target)
 ON CONFLICT (tenant_id,project_id,bug_id) DO UPDATE SET revision=status_outbox.revision+1,
  state=CASE WHEN status_outbox.state='idle' THEN 'pending' ELSE status_outbox.state END,
  available_at=CASE WHEN status_outbox.state='idle' THEN now() ELSE status_outbox.available_at END;
END $$;

CREATE FUNCTION queue_direct_evidence_status() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP <> 'DELETE' THEN PERFORM enqueue_evidence_status(NEW.tenant_id,NEW.project_id,NEW.bug_id); END IF;
 IF TG_OP = 'DELETE' OR (TG_OP = 'UPDATE' AND
     (OLD.tenant_id,OLD.project_id,OLD.bug_id) IS DISTINCT FROM (NEW.tenant_id,NEW.project_id,NEW.bug_id)) THEN
  PERFORM enqueue_evidence_status(OLD.tenant_id,OLD.project_id,OLD.bug_id);
 END IF;
 RETURN COALESCE(NEW,OLD);
END $$;
CREATE TRIGGER status_issue_evidence AFTER INSERT OR UPDATE OR DELETE ON gitlab_issue_links
 FOR EACH ROW EXECUTE FUNCTION queue_direct_evidence_status();
CREATE TRIGGER status_archon_evidence AFTER INSERT OR UPDATE OR DELETE ON archon_runs
 FOR EACH ROW EXECUTE FUNCTION queue_direct_evidence_status();
CREATE TRIGGER status_bug_mr_evidence AFTER INSERT OR UPDATE OR DELETE ON bug_merge_requests
 FOR EACH ROW EXECUTE FUNCTION queue_direct_evidence_status();

CREATE FUNCTION queue_pipeline_status() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE item record;
BEGIN
 FOR item IN SELECT DISTINCT tenant_id,project_id,bug_id FROM bug_merge_requests
  WHERE (TG_OP <> 'DELETE' AND (tenant_id,project_id,gitlab_project_id,mr_id) =
         (NEW.tenant_id,NEW.project_id,NEW.gitlab_project_id,NEW.mr_id))
     OR (TG_OP <> 'INSERT' AND (tenant_id,project_id,gitlab_project_id,mr_id) =
         (OLD.tenant_id,OLD.project_id,OLD.gitlab_project_id,OLD.mr_id))
 LOOP PERFORM enqueue_evidence_status(item.tenant_id,item.project_id,item.bug_id); END LOOP;
 RETURN COALESCE(NEW,OLD);
END $$;
CREATE TRIGGER status_pipeline_evidence AFTER INSERT OR UPDATE OR DELETE ON gitlab_pipelines
 FOR EACH ROW EXECUTE FUNCTION queue_pipeline_status();
CREATE TRIGGER status_mr_evidence AFTER INSERT OR UPDATE OR DELETE ON merge_requests
 FOR EACH ROW EXECUTE FUNCTION queue_pipeline_status();
