import base64
import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('save_results', Path(__file__).parents[1] / 'helpers/save_results.py')
helper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helper)


class SaveResultsTests(unittest.TestCase):
    def test_checksums_are_checked_before_creating_destination(self):
        data = b'1234'
        files = [{'name': name, 'data': base64.b64encode(data).decode(), 'sha256': hashlib.sha256(data).hexdigest()}
                 for name in ('job.json', 'manifest.json')]
        with tempfile.TemporaryDirectory() as temporary:
            destination = Path(temporary) / 'results'
            files[-1]['sha256'] = '0' * 64
            with self.assertRaisesRegex(ValueError, 'Invalid result content'):
                helper.save({'target': str(destination), 'files': files})
            self.assertFalse(destination.exists())
