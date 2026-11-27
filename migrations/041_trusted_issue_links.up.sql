-- Keep original links and audit intact. An automatically message-bound link is
-- usable only while at least one audited message uniquely identifies its bug.
CREATE VIEW trusted_gitlab_issue_links AS
SELECT l.* FROM gitlab_issue_links l
WHERE NOT EXISTS (
 SELECT 1 FROM gitlab_issue_link_audit a
 WHERE (a.tenant_id,a.project_id,a.gitlab_project_id,a.issue_iid,a.bug_id)=
       (l.tenant_id,l.project_id,l.gitlab_project_id,l.issue_iid,l.bug_id)
) OR EXISTS (
 SELECT 1 FROM gitlab_issue_link_audit a
 WHERE (a.tenant_id,a.project_id,a.gitlab_project_id,a.issue_iid,a.bug_id)=
       (l.tenant_id,l.project_id,l.gitlab_project_id,l.issue_iid,l.bug_id)
 AND (a.channel_id IS NULL OR (
   SELECT count(DISTINCT status_canonical(m.tenant_id,m.project_id,m.bug_id))=1
      AND bool_and(status_canonical(m.tenant_id,m.project_id,m.bug_id) IS NOT NULL)
      AND bool_and(status_canonical(m.tenant_id,m.project_id,m.bug_id)=status_canonical(l.tenant_id,l.project_id,l.bug_id))
   FROM message_bindings m
   WHERE (m.tenant_id,m.project_id,m.channel_id,m.buzz_event_id)=
         (a.tenant_id,a.project_id,a.channel_id,a.buzz_event_id)
 ))
);

CREATE FUNCTION queue_message_link_review() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE item record;
BEGIN
 FOR item IN SELECT DISTINCT a.tenant_id,a.project_id,a.bug_id FROM gitlab_issue_link_audit a
  WHERE (TG_OP <> 'DELETE' AND (a.tenant_id,a.project_id,a.channel_id,a.buzz_event_id)=
        (NEW.tenant_id,NEW.project_id,NEW.channel_id,NEW.buzz_event_id))
     OR (TG_OP <> 'INSERT' AND (a.tenant_id,a.project_id,a.channel_id,a.buzz_event_id)=
        (OLD.tenant_id,OLD.project_id,OLD.channel_id,OLD.buzz_event_id))
 LOOP PERFORM enqueue_evidence_status(item.tenant_id,item.project_id,item.bug_id); END LOOP;
 RETURN COALESCE(NEW,OLD);
END $$;
CREATE TRIGGER status_issue_link_message AFTER INSERT OR UPDATE OR DELETE ON message_bindings
 FOR EACH ROW EXECUTE FUNCTION queue_message_link_review();
