import json
from pathlib import Path
import unittest
from sanitize import assert_safe

class FixtureSafetyTests(unittest.TestCase):
    def test_every_export_is_safe(self):
        root = Path(__file__).parent.parent / 'fixtures' / 'prod-replay'
        if not root.exists(): self.skipTest('local production-derived replay fixtures unavailable')
        paths = list((root/'gitlab').rglob('*.json')) + list((root/'buzz').rglob('*.json'))
        self.assertGreaterEqual(len(paths), 64)
        for path in paths:
            with self.subTest(path=path):
                assert_safe(json.loads(path.read_text(encoding='utf-8')))

