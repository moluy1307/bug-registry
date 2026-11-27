-- One Archon run identity must never authorize multiple claims in one scope.
-- Existing duplicate rows cause migration failure and require manual review.
CREATE UNIQUE INDEX issue_dispatch_claims_run_unique
 ON issue_dispatch_claims (tenant_id,project_id,delivery_id);
