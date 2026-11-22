ALTER TABLE occurrences ADD COLUMN observed_at double precision;
UPDATE occurrences SET observed_at=received_at;
ALTER TABLE occurrences ALTER COLUMN observed_at SET NOT NULL;
