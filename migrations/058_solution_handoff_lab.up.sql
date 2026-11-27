ALTER TABLE issue_dispatch_claims ADD COLUMN solution_revision bigint;
ALTER TABLE issue_dispatch_claims ADD COLUMN solution_sha256 text;
ALTER TABLE issue_dispatch_claims ADD CONSTRAINT solution_handoff_lab_pair CHECK (
 (solution_revision IS NULL AND solution_sha256 IS NULL) OR
 (solution_revision > 0 AND solution_sha256 ~ '^[0-9a-f]{64}$'));
