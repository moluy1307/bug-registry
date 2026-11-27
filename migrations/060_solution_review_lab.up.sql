-- Lab-only operator review state; existing verified/proposed rows are preserved.
ALTER TABLE solution_gate_current DROP CONSTRAINT solution_gate_current_state_check;
ALTER TABLE solution_gate_current ADD CONSTRAINT solution_gate_current_state_check
 CHECK (state IN ('proposed','verified','rejected'));
ALTER TABLE solution_gate_events DROP CONSTRAINT solution_gate_events_action_check;
ALTER TABLE solution_gate_events ADD CONSTRAINT solution_gate_events_action_check
 CHECK (action IN ('proposed','verified','rejected','dispatch'));
