DO $$ BEGIN
 IF EXISTS (SELECT 1 FROM gitlab_native_requeue_audit) THEN
  RAISE EXCEPTION '037 rollback refused: preserve native requeue audit first';
 END IF;
END $$;
DROP TABLE gitlab_native_requeue_audit;
