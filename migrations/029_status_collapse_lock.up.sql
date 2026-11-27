CREATE OR REPLACE FUNCTION collapse_status_aliases(t text,p text) RETURNS void LANGUAGE plpgsql AS $$
DECLARE r record; target uuid;
BEGIN
 IF NOT pg_try_advisory_xact_lock(hashtextextended(json_build_array(t,p)::text,739)) THEN RETURN; END IF;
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
