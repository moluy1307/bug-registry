import unittest
from tests.support import free_port

class PortTests(unittest.TestCase):
    def test_port_is_in_lane_range(self):
        self.assertIn(free_port(), range(56201, 56300))
