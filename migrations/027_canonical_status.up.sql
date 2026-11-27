ALTER TABLE status_outbox ADD COLUMN retired boolean NOT NULL DEFAULT false;
CREATE FUNCTION status_canonical(t text, p text, target uuid) RETURNS uuid LANGUAGE sql STABLE AS $$
 WITH RECURSIVE chain AS (
  SELECT b.id,b.superseded_by,ARRAY[b.id] visited FROM bugs b WHERE (b.tenant_id,b.project_id,b.id)=(t,p,
   COALESCE((SELECT l.bug_id FROM confirmed_alert_links l JOIN occurrences o ON
    (o.tenant_id,o.project_id,o.id)=(l.tenant_id,l.project_id,l.occurrence_id)
    WHERE (o.tenant_id,o.project_id,o.bug_id)=(t,p,target)
    AND NOT EXISTS (SELECT 1 FROM occurrences x WHERE (x.tenant_id,x.project_id,x.bug_id)=(t,p,target) AND x.source='graylog')
    ORDER BY l.confirmed_at,l.occurrence_id LIMIT 1),target))
  UNION ALL SELECT b.id,b.superseded_by,c.visited||b.id FROM chain c JOIN bugs b
   ON (b.tenant_id,b.project_id,b.id)=(t,p,c.superseded_by) WHERE NOT b.id=ANY(c.visited)
 ) SELECT id FROM chain WHERE superseded_by IS NULL LIMIT 1
$$;
CREATE OR REPLACE FUNCTION queue_status_change() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE target uuid;
BEGIN
 target := status_canonical(NEW.tenant_id,NEW.project_id,NEW.bug_id);
 IF target IS NOT NULL THEN
 INSERT INTO status_outbox (tenant_id,project_id,bug_id) VALUES (NEW.tenant_id,NEW.project_id,target)
 ON CONFLICT (tenant_id,project_id,bug_id) DO UPDATE SET revision=status_outbox.revision+1,
 state=CASE WHEN status_outbox.state='idle' THEN 'pending' ELSE status_outbox.state END,
 available_at=CASE WHEN status_outbox.state='idle' THEN now() ELSE status_outbox.available_at END;
 END IF;
 IF TG_OP='UPDATE' AND OLD.bug_id IS DISTINCT FROM NEW.bug_id THEN
  target := status_canonical(OLD.tenant_id,OLD.project_id,OLD.bug_id);
  IF target IS NOT NULL THEN
   INSERT INTO status_outbox (tenant_id,project_id,bug_id) VALUES (OLD.tenant_id,OLD.project_id,target)
   ON CONFLICT (tenant_id,project_id,bug_id) DO UPDATE SET revision=status_outbox.revision+1,
   state=CASE WHEN status_outbox.state='idle' THEN 'pending' ELSE status_outbox.state END,
   available_at=CASE WHEN status_outbox.state='idle' THEN now() ELSE status_outbox.available_at END;
  END IF;
 END IF;
 RETURN NEW;
END $$;
CREATE OR REPLACE FUNCTION queue_supersession_status() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE target uuid;
BEGIN
 target := status_canonical(NEW.tenant_id,NEW.project_id,NEW.id);
 IF target IS NOT NULL THEN
  INSERT INTO status_outbox (tenant_id,project_id,bug_id) VALUES (NEW.tenant_id,NEW.project_id,target)
  ON CONFLICT (tenant_id,project_id,bug_id) DO UPDATE SET revision=status_outbox.revision+1,
   state=CASE WHEN status_outbox.state='idle' THEN 'pending' ELSE status_outbox.state END,
   available_at=CASE WHEN status_outbox.state='idle' THEN now() ELSE status_outbox.available_at END;
 END IF;
 RETURN NEW;
END $$;
CREATE FUNCTION collapse_status_aliases(t text,p text) RETURNS void LANGUAGE plpgsql AS $$
DECLARE r record; target uuid;
BEGIN
 FOR r IN SELECT * FROM status_outbox WHERE tenant_id=t AND project_id=p AND NOT retired ORDER BY bug_id FOR UPDATE LOOP
  target := status_canonical(t,p,r.bug_id);
  IF target IS NOT NULL AND target <> r.bug_id THEN
   IF (r.lease_until IS NOT NULL AND r.lease_until > now()) OR EXISTS (
    SELECT 1 FROM status_outbox q WHERE (q.tenant_id,q.project_id,q.bug_id)=(t,p,target)
    AND q.lease_until IS NOT NULL AND q.lease_until > now()) THEN
    CONTINUE;
   END IF;
   INSERT INTO status_outbox(tenant_id,project_id,bug_id,channel_id,root_id,event_id,signed_event,prepared_hash,delivered_hash,last_sent_at)
   VALUES(t,p,target,r.channel_id,r.root_id,r.event_id,r.signed_event,r.prepared_hash,r.delivered_hash,r.last_sent_at)
   ON CONFLICT (tenant_id,project_id,bug_id) DO UPDATE SET
    revision=status_outbox.revision+1,state='pending',available_at=now(),
    channel_id=COALESCE(status_outbox.channel_id,EXCLUDED.channel_id),root_id=COALESCE(status_outbox.root_id,EXCLUDED.root_id),
    event_id=COALESCE(status_outbox.event_id,EXCLUDED.event_id),signed_event=COALESCE(status_outbox.signed_event,EXCLUDED.signed_event),
    prepared_hash=COALESCE(status_outbox.prepared_hash,EXCLUDED.prepared_hash),
    delivered_hash=CASE WHEN status_outbox.delivered_hash IS NOT NULL THEN '' ELSE NULL END,
    last_sent_at=COALESCE(status_outbox.last_sent_at,EXCLUDED.last_sent_at);
   IF r.event_id IS NULL THEN
    DELETE FROM status_outbox WHERE (tenant_id,project_id,bug_id)=(t,p,r.bug_id);
   ELSE
    UPDATE status_outbox SET state='idle',retired=true,lease_owner=NULL,lease_until=NULL
     WHERE (tenant_id,project_id,bug_id)=(t,p,r.bug_id);
   END IF;
  END IF;
 END LOOP;
END $$;
CREATE FUNCTION collapse_status_after_link() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN PERFORM collapse_status_aliases(NEW.tenant_id,NEW.project_id); RETURN NEW; END $$;
CREATE TRIGGER status_link_collapse AFTER INSERT ON confirmed_alert_links FOR EACH ROW EXECUTE FUNCTION collapse_status_after_link();
CREATE TRIGGER status_merge_collapse AFTER UPDATE OF superseded_by ON bugs FOR EACH ROW
 WHEN (OLD.superseded_by IS DISTINCT FROM NEW.superseded_by) EXECUTE FUNCTION collapse_status_after_link();
DO $$ DECLARE s record; BEGIN FOR s IN SELECT DISTINCT tenant_id,project_id FROM status_outbox LOOP PERFORM collapse_status_aliases(s.tenant_id,s.project_id); END LOOP; END $$;
