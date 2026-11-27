-- Legacy copies remain in inbox. Refuse to destroy any newly received data.
DO $$ BEGIN
 IF EXISTS (SELECT 1 FROM gitlab_native_inbox WHERE NOT migrated_legacy) THEN
  RAISE EXCEPTION '035 rollback refused: archive and explicitly preserve native receipts first';
 END IF;
END $$;
DROP TABLE gitlab_native_inbox;
