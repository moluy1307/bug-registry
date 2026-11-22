import unittest
from unittest.mock import patch

import dbpool


class ConnectionTimeoutTests(unittest.TestCase):
    def test_new_connection_has_a_bounded_connect_timeout(self):
        with patch('dbpool.psycopg.connect', side_effect=RuntimeError('stop')) as connect:
            with self.assertRaisesRegex(RuntimeError, 'stop'):
                with dbpool.connect('test-dsn'):
                    pass
        self.assertGreater(connect.call_args.kwargs['connect_timeout'], 0)
        self.assertLessEqual(connect.call_args.kwargs['connect_timeout'], 10)
