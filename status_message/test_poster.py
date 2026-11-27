import unittest

from status_message.poster import MemoryPoster


class PosterTest(unittest.TestCase):
    def test_prepared_event_can_be_sent_twice_without_duplicate(self):
        poster = MemoryPoster()
        event_id, event = poster.prepare('channel', 'root', 'status', timeout=1)
        self.assertIsNone(poster.fetch('channel', event_id, timeout=1))
        poster.send(event, timeout=1)
        poster.send(event, timeout=1)
        self.assertEqual(poster.fetch('channel', event_id, timeout=1)['content'], 'status')
        self.assertEqual(len(poster.events), 1)
