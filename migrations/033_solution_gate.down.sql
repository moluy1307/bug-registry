ALTER TABLE archon_runs DROP COLUMN solution_sha256;
ALTER TABLE archon_runs DROP COLUMN solution_revision;
DROP TABLE solution_gate_events;
DROP TABLE solution_gate_current;
