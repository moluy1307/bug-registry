import unittest
from unittest.mock import patch

from api.archon_reconciler import ArchonReader
from adapter_archon import DispatchUnanswered


class ArchonReaderTest(unittest.TestCase):
    def test_jobs_reports_unanswered_and_runs_other_jobs(self):
        from api.jobs import Jobs
        runner=Jobs('dsn','tenant','project',env={},archon=lambda:{'checked':1,'settled':0,'unanswered':1})
        with patch('retention.purge',return_value={}): result=runner.run_once()
        self.assertEqual(result['archon_reconcile'],'failed:unanswered')
        self.assertEqual(result['retention_purge'],'ok')
        self.assertIn('registry_job_runs_total{job="archon_reconcile",outcome="failed"} 1',runner.metrics())

    def test_jobs_exports_native_backlog_only_after_sample(self):
        from api.jobs import Jobs
        runner=Jobs('dsn','tenant','project',env={'REGISTRY_GITLAB_NATIVE_ENABLED':'enabled'},replay_process=lambda *args:None)
        self.assertNotIn('registry_gitlab_native_inbox{',runner.metrics())
        with patch('inbox.replay_pending',return_value=0), patch('api.gitlab_native_inbox.replay_pending',return_value=0), patch('api.gitlab_native_inbox.backlog',return_value={'pending':2,'parked':1}):
            runner._inbox_replay()
        self.assertIn('registry_gitlab_native_inbox{state="parked"} 1',runner.metrics())

    def test_native_body_redaction_is_opt_in_and_counted(self):
        from api.jobs import Jobs
        runner=Jobs('dsn','tenant','project',env={'RETENTION_GITLAB_NATIVE_BODY_DAYS':'7'})
        with patch('retention.purge',return_value={}), patch('api.gitlab_native_inbox.redact_processed',return_value=2) as redact:
            runner._retention_purge()
        redact.assert_called_once_with('dsn','tenant','project',7)
        self.assertIn('registry_gitlab_native_bodies_redacted_total 2',runner.metrics())

    def test_refuses_insecure_origin_and_missing_token(self):
        with self.assertRaises(ValueError): ArchonReader('http://example.invalid','token',object())
        with self.assertRaises(ValueError): ArchonReader('https://example.invalid','',object())

    def test_requires_proven_run_and_refuses_unknown_status(self):
        class Store:
            def run_id_for_dispatch(self,key): return 'f82409f1-0a0c-44f4-a948-2546c0ad72ca'
        client=ArchonReader('https://archon.example','fixture-token',Store())
        with patch.object(client,'_get',return_value={'run':{'id':'other','status':'completed'}}):
            with self.assertRaises(DispatchUnanswered): client.find('key')
        with patch.object(client,'_get',return_value={'run':{'id':Store().run_id_for_dispatch('key'),'status':'paused'}}):
            with self.assertRaises(DispatchUnanswered): client.find('key')
        with patch.object(client,'_get',return_value={'run':{'id':Store().run_id_for_dispatch('key'),'status':'completed'}}):
            self.assertEqual(client.find('key')['status'],'done')

    def test_missing_run_never_calls_gateway(self):
        class Store:
            def run_id_for_dispatch(self,key): return None
        client=ArchonReader('https://archon.example','fixture-token',Store())
        with patch.object(client,'_get') as get:
            with self.assertRaises(DispatchUnanswered): client.find('unknown')
            get.assert_not_called()

    def test_total_gateway_wait_is_bounded(self):
        import time
        class Store:
            def run_id_for_dispatch(self,key): return 'f82409f1-0a0c-44f4-a948-2546c0ad72ca'
        client=ArchonReader('https://archon.example','fixture-token',Store(),timeout=.05)
        with patch.object(client,'_get',side_effect=lambda _:time.sleep(.3)):
            started=time.monotonic()
            with self.assertRaises(DispatchUnanswered): client.find('key')
            self.assertLess(time.monotonic()-started,.2)

    def test_invalid_configuration_fails_closed(self):
        from api.jobs import archon_from_env
        self.assertIsNone(archon_from_env({}))
        with self.assertRaises(ValueError): archon_from_env({'REGISTRY_ARCHON_RECONCILE':'invalid'})
        with self.assertRaises(ValueError): archon_from_env({'REGISTRY_ARCHON_RECONCILE':'enabled',
            'REGISTRY_DATABASE_URL':'dsn','REGISTRY_TENANT_ID':'t','REGISTRY_PROJECT_ID':'p'})

    def test_native_receiver_and_worker_configuration_must_match(self):
        from api.jobs import validate_native_config
        validate_native_config({'REGISTRY_GITLAB_NATIVE_ENABLED':'disabled'},'disabled')
        with self.assertRaises(ValueError): validate_native_config({'REGISTRY_GITLAB_NATIVE_ENABLED':'enabled'},'disabled')
        env={'REGISTRY_GITLAB_NATIVE_ENABLED':'enabled','REGISTRY_TENANT_ID':'t','REGISTRY_PROJECT_ID':'p',
             'REGISTRY_WEBHOOK_GITLAB_NATIVE':'n','REGISTRY_WEBHOOK_GITLAB_NATIVE_TENANT':'t',
             'REGISTRY_WEBHOOK_GITLAB_NATIVE_PROJECT':'p','REGISTRY_GITLAB_NATIVE_PROJECT_ID':'1',
             'REGISTRY_WEBHOOK_GITLAB':'g','REGISTRY_WEBHOOK_GITLAB_TENANT':'t','REGISTRY_WEBHOOK_GITLAB_PROJECT':'other'}
        with self.assertRaises(ValueError): validate_native_config(env,'enabled')
        env['REGISTRY_WEBHOOK_GITLAB_PROJECT']='p'
        validate_native_config(env,'enabled')
        env['REGISTRY_GITLAB_NATIVE_PROJECT_ID']='٠١'
        with self.assertRaises(ValueError): validate_native_config(env,'enabled')
        env['REGISTRY_GITLAB_NATIVE_PROJECT_ID']='1';env['REGISTRY_WEBHOOK_GITLAB']='n'
        with self.assertRaises(ValueError): validate_native_config(env,'enabled')
