-- Preserve the source-provided MR link independently from lifecycle state.
ALTER TABLE merge_requests ADD COLUMN url text;
ALTER TABLE merge_requests ADD COLUMN url_event_time double precision;
