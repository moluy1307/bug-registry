ALTER TABLE issue_dispatch_claims ADD COLUMN run_state text NOT NULL DEFAULT 'unknown'
 CHECK (run_state IN ('unknown','queued','running','done','failed'));
ALTER TABLE issue_dispatch_claims ADD COLUMN run_observed_at timestamptz;
