CREATE INDEX inbox_pending_scope_idx ON inbox (tenant_id,project_id,source,delivery_id) WHERE processed_at IS NULL;
