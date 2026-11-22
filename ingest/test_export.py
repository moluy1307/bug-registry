import json
import tempfile
from pathlib import Path
import unittest
from sanitize import export_gitlab

class ExportTests(unittest.TestCase):
    def test_export_walks_files_with_opaque_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp); source = base/'source'; source.mkdir(); (source/'issues').mkdir()
            (source/'issues'/'notes.json').write_text(json.dumps([{'id': 1, 'body': 'failed reproduce-gate x@example.invalid'}]))
            output = base/'out'
            self.assertEqual(export_gitlab(source, output, b'key'), 1)
            files = list(output.rglob('*.json'))
            self.assertEqual(len(files), 1)
            self.assertNotIn('issues', str(files[0].relative_to(output)))
            self.assertNotIn('example.invalid', files[0].read_text())
