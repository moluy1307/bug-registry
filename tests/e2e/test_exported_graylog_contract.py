"""Contract guard based on field references in the exported n8n workflow.

This is a synthetic item, not a captured production webhook. The export proves
that message is used as text, but does not establish identity or timestamp
equivalence with the Graylog search API; rejecting it is deliberate.
"""
import unittest

from api.alert_annotation import annotate


class ExportedGraylogContractTest(unittest.TestCase):
    def test_split_item_is_not_silently_accepted_as_registry_backlog(self):
        item = {
            'id': 'example-id', 'index': 'example-index',
            'message': 'TypeError: example',
            'fields': {'filebeat_environment': 'dev', 'filebeat_container_name': 'worker'},
        }
        class NoDatabase:
            def connect(self):
                raise AssertionError('unvalidated event must not reach persistence')

        status, body = annotate(NoDatabase(), {'backlog': [item]})
        self.assertEqual(status, 400)
        self.assertEqual(body, {'error': 'invalid backlog message'})


if __name__ == '__main__':
    unittest.main()
