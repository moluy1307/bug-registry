import os
import subprocess
import sys
import unittest

class EntryTest(unittest.TestCase):
    def test_metrics_include_every_counter(self):
        from status_message.worker import metrics_text
        counters = dict.fromkeys(('delivered', 'unchanged', 'retried', 'dead_lettered', 'lease_lost', 'rate_limited'), 0)
        for name in counters:
            self.assertIn('registry_status_' + name + '_total 0', metrics_text(counters))

    def test_metrics_http_listener_exposes_all_counters(self):
        import threading
        import urllib.request
        from http.server import ThreadingHTTPServer
        from unittest.mock import patch
        from status_message.__main__ import main
        counters = dict.fromkeys(('delivered', 'unchanged', 'retried', 'dead_lettered', 'lease_lost', 'rate_limited'), 2)
        entered = threading.Event()
        release = threading.Event()
        env = {'REGISTRY_BUZZ_RELAY_URL': 'ws://localhost', 'REGISTRY_BOT_SECRET_KEY': '00' * 31 + '01',
               'REGISTRY_DATABASE_URL': 'fixture', 'REGISTRY_TENANT_ID': 't', 'REGISTRY_PROJECT_ID': 'p',
               'REGISTRY_STATUS_METRICS_PORT': '0'}
        listeners = []
        def listener(address, handler):
            server = ThreadingHTTPServer(address, handler)
            listeners.append(server)
            return server
        def step():
            entered.set()
            release.wait(5)
            raise KeyboardInterrupt()
        with patch('status_message.__main__.StatusWorker') as worker, \
             patch('status_message.__main__.StatusStore'), patch('status_message.__main__.Registry'), \
             patch('status_message.__main__.ThreadingHTTPServer', side_effect=listener):
            worker.return_value.metrics = counters
            worker.return_value.run_once.side_effect = step
            thread = threading.Thread(target=main, args=(env, lambda relay, key: object()))
            thread.start()
            try:
                self.assertTrue(entered.wait(5))
                with urllib.request.urlopen(f'http://127.0.0.1:{listeners[0].server_port}/metrics', timeout=2) as response:
                    body = response.read().decode()
                for name in counters:
                    self.assertIn('registry_status_' + name + '_total 2', body)
            finally:
                release.set()
                thread.join(5)
                self.assertFalse(thread.is_alive())

    def test_metrics_bind_host_can_be_set_for_private_monitoring_network(self):
        from unittest.mock import patch
        from status_message.__main__ import main
        env = {'REGISTRY_BUZZ_RELAY_URL': 'ws://localhost', 'REGISTRY_BOT_SECRET_KEY': '00' * 31 + '01',
               'REGISTRY_DATABASE_URL': 'fixture', 'REGISTRY_TENANT_ID': 't', 'REGISTRY_PROJECT_ID': 'p',
               'REGISTRY_STATUS_METRICS_HOST': '0.0.0.0', 'REGISTRY_STATUS_METRICS_PORT': '0'}
        with patch('status_message.__main__.StatusWorker') as worker, \
             patch('status_message.__main__.StatusStore'), patch('status_message.__main__.Registry'), \
             patch('status_message.__main__.ThreadingHTTPServer') as server:
            worker.return_value.run_once.side_effect = KeyboardInterrupt()
            self.assertEqual(main(env, lambda relay, key: object()), 0)
            self.assertEqual(server.call_args.args[0], ('0.0.0.0', 0))

    def test_missing_key_fails_without_echoing_other_values(self):
        env = dict(os.environ, REGISTRY_BUZZ_RELAY_URL='ws://localhost', REGISTRY_PROJECT_ID='fixture', REGISTRY_TENANT_ID='fixture')
        env.pop('REGISTRY_BOT_SECRET_KEY', None)
        result = subprocess.run([sys.executable, '-m', 'status_message'], env=env, capture_output=True, text=True, timeout=5)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('requires relay URL and bot key', result.stderr)
        self.assertNotIn('secret-fixture', result.stdout + result.stderr)

    def test_missing_relay_does_not_print_key(self):
        env = dict(os.environ, REGISTRY_BOT_SECRET_KEY='secret-fixture')
        env.pop('REGISTRY_BUZZ_RELAY_URL', None)
        result = subprocess.run([sys.executable, '-m', 'status_message'], env=env, capture_output=True, text=True, timeout=5)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn('secret-fixture', result.stdout + result.stderr)

    def test_configured_worker_runs_and_logs_metrics(self):
        from unittest.mock import patch
        from status_message.__main__ import main
        env = {'REGISTRY_BUZZ_RELAY_URL': 'ws://localhost', 'REGISTRY_BOT_SECRET_KEY': '00' * 31 + '01',
               'REGISTRY_DATABASE_URL': 'fixture', 'REGISTRY_TENANT_ID': 't', 'REGISTRY_PROJECT_ID': 'p',
               'REGISTRY_STATUS_METRICS_PORT': '0'}
        with patch('status_message.__main__.StatusWorker') as worker, \
             patch('status_message.__main__.StatusStore'), patch('status_message.__main__.Registry'), \
             patch('status_message.__main__.logging.info') as log:
            worker.return_value.run_once.side_effect = ['delivered', KeyboardInterrupt()]
            worker.return_value.metrics = {'delivered': 1}
            self.assertEqual(main(env, lambda relay, key: object()), 0)
            log.assert_called_once_with('status worker metrics %s', {'delivered': 1})

    def test_worker_continues_after_unexpected_exception(self):
        from unittest.mock import patch
        from status_message.__main__ import main
        env = {'REGISTRY_BUZZ_RELAY_URL': 'ws://localhost', 'REGISTRY_BOT_SECRET_KEY': '00' * 31 + '01',
               'REGISTRY_DATABASE_URL': 'fixture', 'REGISTRY_TENANT_ID': 't', 'REGISTRY_PROJECT_ID': 'p',
               'REGISTRY_STATUS_METRICS_PORT': '0'}
        with patch('status_message.__main__.StatusWorker') as worker, \
             patch('status_message.__main__.StatusStore'), patch('status_message.__main__.Registry'), \
             patch('status_message.__main__.time.sleep'):
            worker.return_value.run_once.side_effect = [RuntimeError('failure'), KeyboardInterrupt()]
            self.assertEqual(main(env, lambda relay, key: object()), 0)
            self.assertEqual(worker.return_value.run_once.call_count, 2)

    def test_idle_iterations_do_not_log_metrics_each_second(self):
        from unittest.mock import patch
        from status_message.__main__ import main
        env = {'REGISTRY_BUZZ_RELAY_URL': 'ws://localhost', 'REGISTRY_BOT_SECRET_KEY': '00' * 31 + '01',
               'REGISTRY_DATABASE_URL': 'fixture', 'REGISTRY_TENANT_ID': 't', 'REGISTRY_PROJECT_ID': 'p',
               'REGISTRY_STATUS_METRICS_PORT': '0'}
        with patch('status_message.__main__.StatusWorker') as worker, \
             patch('status_message.__main__.StatusStore'), patch('status_message.__main__.Registry'), \
             patch('status_message.__main__.time.sleep'), patch('status_message.__main__.logging.info') as log:
            worker.return_value.run_once.side_effect = ['empty', 'empty', KeyboardInterrupt()]
            worker.return_value.metrics = {'delivered': 0}
            self.assertEqual(main(env, lambda relay, key: object()), 0)
            log.assert_not_called()
