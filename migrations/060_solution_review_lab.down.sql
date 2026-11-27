-- Refuse to erase review history or make rejected solutions dispatchable.
DO $$ BEGIN
 IF EXISTS (SELECT 1 FROM solution_gate_current WHERE state='rejected') OR
    EXISTS (SELECT 1 FROM solution_gate_events WHERE action='rejected') THEN
   RAISE EXCEPTION 'rejected solution review history must be retained';
 END IF;
END $$;
ALTER TABLE solution_gate_current DROP CONSTRAINT solution_gate_current_state_check;
ALTER TABLE solution_gate_current ADD CONSTRAINT solution_gate_current_state_check
 CHECK (state IN ('proposed','verified'));
ALTER TABLE solution_gate_events DROP CONSTRAINT solution_gate_events_action_check;
ALTER TABLE solution_gate_events ADD CONSTRAINT solution_gate_events_action_check
 CHECK (action IN ('proposed','verified','dispatch'));
