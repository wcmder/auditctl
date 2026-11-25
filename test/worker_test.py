import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('worker', Path(__file__).parents[1] / 'worker/audit_worker.py')
worker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(worker)


class WorkerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.original = worker.ROOT
        worker.ROOT = self.root
        worker.CODE = Path(spec.origin).read_text()

    def tearDown(self):
        worker.ROOT = self.original
        self.temp.cleanup()

    def upload(self):
        data = b'fixture source'
        manifest = {'files': [{'path': 'src/example.txt', 'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()}], 'total_bytes': len(data)}
        request = {'run_id': 'run-' + '1' * 32, 'snapshot': {'manifest': manifest, 'files': [{'path': 'src/example.txt', 'data': base64.b64encode(data).decode()}]}}
        with patch.object(worker, 'doctor', return_value={'exit_code': 0}):
            worker.upload(request)
        return worker.run_path(request['run_id']), request

    def test_upload_checksums_and_duplicate_run_rejected(self):
        path, request = self.upload()
        self.assertEqual(worker.verify_source(path)['total_bytes'], 14)
        with self.assertRaises(FileExistsError):
            worker.upload(request)
        request['run_id'] = 'run-' + '2' * 32
        request['snapshot']['files'][0]['data'] = base64.b64encode(b'tampered').decode()
        with self.assertRaisesRegex(ValueError, 'checksum'):
            worker.upload(request)
        self.assertFalse((self.root / 'runs' / request['run_id']).exists())

    def test_upload_rejects_client_limits_above_worker_ceiling(self):
        _, request = self.upload()
        request['run_id'] = 'run-' + '3' * 32
        request['snapshot']['manifest']['limits'] = {'max_workspace_mib': 129}
        with self.assertRaisesRegex(ValueError, 'size limit'):
            worker.upload(request)

    def test_safe_reads_reject_symlink_and_traversal(self):
        (self.root / 'link').symlink_to('/etc/passwd')
        for name in ('../escape', '/etc/passwd', 'a/../b', 'a\\b'):
            with self.assertRaises(ValueError):
                worker.read_regular(self.root, name)
        with self.assertRaises(OSError):
            worker.read_regular(self.root, 'link')

    def test_mcp_never_writes_arbitrary_paths_or_reads_host_files(self):
        path, _ = self.upload()
        with self.assertRaises(ValueError):
            worker.tool_call(path, 'write_report', {'name': '../../escape', 'content': 'bad'})
        with self.assertRaises(ValueError):
            worker.tool_call(path, 'read_source', {'path': '/etc/passwd'})
        self.assertIn('fixture source', worker.tool_call(path, 'read_source', {'path': 'src/example.txt'})['text'])
        worker.tool_call(path, 'write_report', {'name': 'REPORT.md', 'content': '# Fixture'})
        self.assertEqual(worker.tool_call(path, 'read_report', {'name': 'REPORT.md'})['content'], '# Fixture')
        for action, arguments in [('write_report', {'name': 'REPORT.md', 'content': 'forbidden'}), ('delegate', {'task': 'forbidden'})]:
            with self.assertRaisesRegex(ValueError, 'coordinator'):
                worker.tool_call(path, action, arguments, role='agent-fixture')

    def test_timeout_and_output_flood_are_bounded(self):
        result = worker.bounded_process([sys.executable, '-c', 'import time; time.sleep(5)'], seconds=0.1)
        self.assertEqual(result['blocker'], 'wall_clock_limit')
        result = worker.bounded_process([sys.executable, '-c', 'import time; time.sleep(5)'], input_data=b'x' * 100000, seconds=0.1)
        self.assertEqual(result['blocker'], 'wall_clock_limit')
        result = worker.bounded_process([sys.executable, '-c', 'print("x"*100000)'], limit=100)
        self.assertEqual(result['blocker'], 'output_limit')
        self.assertEqual(len(result['output']), 100)

    def test_incomplete_job_is_downloadable_without_fabricating_findings(self):
        path, _ = self.upload()
        worker.incomplete(path, 'fixture blocker')
        result = worker.rpc({'action': 'fetch', 'run_id': path.name})
        self.assertEqual(result['job']['status'], 'incomplete')
        names = {entry['name'] for entry in result['files']}
        self.assertIn('REPORT.md', names)
        self.assertNotIn('findings.json', names)
        self.assertFalse(worker.validate_reports(path)['valid'])

    def test_source_tampering_detected(self):
        path, _ = self.upload()
        source = path / 'source/src/example.txt'
        source.chmod(0o600)
        source.write_text('changed')
        with self.assertRaisesRegex(ValueError, 'integrity'):
            worker.verify_source(path)

    def test_sandbox_has_only_bounded_scratch_and_readonly_source(self):
        args = worker.sandbox_command(self.root, 'true')
        for flag in ('--unshare-all', '--clearenv', '--die-with-parent', '--remount-ro', '--as=805306368', '--nproc=64', '--size'):
            self.assertIn(flag, args)
        self.assertNotIn('--bind', args)
        self.assertNotIn('/home', args)
        self.assertNotIn('/run', args)

    def test_unknown_native_execution_tool_rejected(self):
        safe = [{'type': 'additional_tools', 'tools': [{'name': 'functions', 'tools': [{'name': 'exec', 'description': '### `list_mcp_resources`'}]}]}]
        worker.assert_tool_inventory(safe)
        safe[0]['tools'][0]['tools'][0]['description'] += '\n### `exec_command`'
        with self.assertRaisesRegex(RuntimeError, 'host tool'):
            worker.assert_tool_inventory(safe)
        with self.assertRaises(RuntimeError):
            worker.assert_tool_inventory([])

    def test_coordinator_completion_requires_both_skill_validators(self):
        path, _ = self.upload()
        validator_calls = []

        def fake_process(command, **kwargs):
            if 'exec' in command:
                for name in worker.REPORTS:
                    content = '{"run_status":"complete"}' if name == 'run-metadata.json' else '[]' if name.endswith('.json') else '# Fixture report'
                    worker.tool_call(path, 'write_report', {'name': name, 'content': content})
                return {'exit_code': 0, 'output': '{"fixture":true}\n', 'blocker': None}
            validator_calls.append(command)
            return {'exit_code': 0, 'output': 'PASS: fixture', 'blocker': None}

        with patch.object(worker, 'doctor'), patch.object(worker, 'runtime_check'), patch.object(worker, 'bounded_process', side_effect=fake_process), patch.object(worker, 'skill_root', return_value=self.root):
            worker.audit_job(path)
        self.assertEqual(worker.state(path)['status'], 'completed')
        self.assertEqual(len(validator_calls), 2)
        self.assertTrue(worker.rpc({'action': 'fetch', 'run_id': path.name})['files'])
        self.assertTrue(json.loads(worker.read_regular(path, 'validation.json'))['valid'])

    def test_model_failure_becomes_incomplete_and_keeps_source_unchanged(self):
        path, _ = self.upload()
        with patch.object(worker, 'doctor'), patch.object(worker, 'runtime_check'), patch.object(worker, 'bounded_process', return_value={'exit_code': -9, 'output': 'fixture timeout', 'blocker': 'wall_clock_limit'}):
            worker.audit_job(path)
        self.assertEqual(worker.state(path)['status'], 'incomplete')
        self.assertIn('wall_clock_limit', worker.state(path)['reason'])
        worker.verify_source(path)

    def test_cancellation_finalizes_reports_after_process_cleanup(self):
        path, _ = self.upload()
        with patch.object(worker, 'doctor'), patch.object(worker, 'runtime_check'), patch.object(worker, 'bounded_process', side_effect=worker.UserCancelled()), patch.object(worker.signal, 'signal'):
            worker.audit_job(path)
        self.assertEqual(worker.state(path)['status'], 'cancelled')
        self.assertEqual(json.loads(worker.read_regular(path / 'reports', 'run-metadata.json'))['run_status'], 'incomplete')

    def test_model_policy_failure_is_surfaced_without_retry(self):
        path, _ = self.upload()
        message = 'This content was flagged for possible cybersecurity risk. Request access through your provider.'
        result = {'exit_code': 1, 'output': 'diagnostic warning\n' + json.dumps({'type': 'turn.failed', 'error': {'message': message}}), 'blocker': None}
        with patch.object(worker, 'doctor'), patch.object(worker, 'runtime_check'), patch.object(worker, 'bounded_process', return_value=result) as process:
            worker.audit_job(path)
        self.assertEqual(process.call_count, 1)
        self.assertEqual(worker.state(path)['reason_code'], 'model_policy_block')
        self.assertIn(message, worker.state(path)['reason'])
        self.assertIn(message.encode(), worker.read_regular(path / 'reports', 'REPORT.md'))

    def test_model_error_fallback_and_non_json_logs(self):
        error = worker.model_failure({'exit_code': 1, 'output': 'warning\nnot json\n', 'blocker': None})
        self.assertEqual(error.code, 'codex_exit')
        self.assertIn('inspect events.jsonl', str(error))
        error = worker.model_failure({'exit_code': 1, 'output': json.dumps({'type': 'error', 'message': 'Quota exceeded'}), 'blocker': None})
        self.assertEqual(error.code, 'model_error')
        self.assertIn('Quota exceeded', str(error))


if __name__ == '__main__':
    unittest.main()
