"""Gateway contract tests; no private endpoint or credentials required."""
from contextlib import nullcontext
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import urllib.error

spec = importlib.util.spec_from_file_location('worker', Path(__file__).parents[1] / 'worker/audit_worker.py')
w = importlib.util.module_from_spec(spec)
spec.loader.exec_module(w)


def answer(content='done', calls=None, finish='stop'):
    return {'choices': [{'finish_reason': finish, 'message': {'content': content, 'tool_calls': calls or []}}]}


def call(name, arguments='{}', identity='call-1'):
    return {'id': identity, 'type': 'function', 'function': {'name': name, 'arguments': arguments}}


class GatewayTests(unittest.TestCase):
    def loop(self, replies, role='coordinator', probe=False):
        with patch.object(w, 'gateway_config', return_value=('unused', 'secret', None)), \
             patch.object(w, 'state', return_value={'model': 'any-future-model'}), \
             patch.object(w, 'remaining_seconds', return_value=60), \
             patch.object(w, 'gateway_request', side_effect=replies) as request, \
             patch.object(w, 'tool_call', return_value={'files': []}) as tool, \
             patch('sys.stdout', new=io.StringIO()):
            result = w.gateway_loop(Path('/unused'), role, 'auditctl.list_files', probe=probe)
            return result, request, tool

    def test_tool_round_trip(self):
        result, request, tool = self.loop([answer(calls=[call('list_files')], finish='tool_calls'), answer()])
        self.assertEqual(result, 'done')
        tool.assert_called_once_with(Path('/unused'), 'list_files', {}, 'coordinator')
        messages = request.call_args.args[1]['messages']
        self.assertEqual(messages[-1]['role'], 'tool')
        self.assertEqual(request.call_args.args[1]['model'], 'any-future-model')

    def test_delegate_cannot_access_coordinator_tools(self):
        for name in ('delegate', 'delegate_batch', 'write_report', 'read_checkpoint', 'shell'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.loop([answer(calls=[call(name)])], role='agent-' + '1' * 32)

    def test_bad_calls_fail_before_execution(self):
        for calls in ([call('read_source')], [call('list_files', '[]')],
                      [call('list_files', '{"offset":true}')], [call('list_files', '{"unexpected":1}')],
                      [call('list_files'), call('list_files')]):
            with self.subTest(calls=calls), self.assertRaises(ValueError):
                self.loop([answer(calls=calls)])

    def test_preflight_requires_real_tool_call(self):
        result, _, tool = self.loop([answer(calls=[call('auditctl_probe')])], probe=True)
        self.assertEqual(result, 'AUDITCTL_AUTH_OK')
        tool.assert_not_called()
        with self.assertRaises(ValueError):
            self.loop([answer('AUDITCTL_AUTH_OK')], probe=True)

    def test_truncation_and_policy_blocks(self):
        with self.assertRaises(ValueError):
            self.loop([answer(finish='length')])
        with self.assertRaises(w.AuditFailure) as caught:
            self.loop([answer(finish='content_filter')])
        self.assertEqual(caught.exception.code, 'model_policy_block')

    def test_runtime_config_permissions_and_name_binding(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(w, 'credential_directory', return_value=Path(tmp)):
            credential = Path(tmp) / 'auditctl-gateway'
            credential.write_text(json.dumps({'name': 'office', 'base_url': 'https://office.example/v1', 'token': 'private-token'}))
            credential.chmod(0o600)
            url, token, _ = w.gateway_config('office')
            self.assertEqual(url, 'https://office.example/v1/chat/completions')
            self.assertEqual(token, 'private-token')
            with self.assertRaises(ValueError):
                w.gateway_config('other')
            credential.chmod(0o644)
            with self.assertRaises(ValueError):
                w.gateway_config('office')
        with patch.dict(w.os.environ, {}, clear=True), self.assertRaises(ValueError):
            w.gateway_config('office')

    def test_credential_validation_and_agent_environment(self):
        value = {'name': 'office', 'base_url': 'https://gateway.example/v1', 'token': 'secret'}
        self.assertEqual(w.validate_gateway_credential(value, 'office'), value)
        for update in ({'name': 'other'}, {'base_url': 'http://gateway.example/v1'}, {'token': 'bad\nheader'}):
            with self.assertRaises(ValueError):
                w.validate_gateway_credential({**value, **update}, 'office')
        with patch.object(w, 'state', return_value={'backend': 'gateway'}), \
             patch.dict(w.os.environ, {'CREDENTIALS_DIRECTORY': '/run/credentials/test', 'TOKEN': 'secret'}):
            env = w.agent_env(Path('/run'))
            self.assertEqual(env['CREDENTIALS_DIRECTORY'], '/run/credentials/test')
            self.assertNotIn('TOKEN', env)
        self.assertEqual(w.checkpoint_config({'backend': 'gateway', 'gateway_name': 'office'})['gateway_name'], 'office')

    def test_anonymous_source_is_closed_and_contains_no_token_in_property(self):
        value = {'name': 'office', 'base_url': 'https://gateway.example/v1', 'token': 'secret'}
        with patch.object(w.os, 'memfd_create', return_value=123, create=True), \
             patch.object(w.os, 'MFD_CLOEXEC', 1, create=True), patch.object(w.os, 'MFD_ALLOW_SEALING', 2, create=True), \
             patch.object(w.os, 'write') as write, patch.object(w.os, 'lseek'), patch.object(w.os, 'close') as close, \
             patch.object(w.fcntl, 'fcntl'), patch.object(w.fcntl, 'F_ADD_SEALS', 1, create=True), \
             patch.object(w.fcntl, 'F_SEAL_WRITE', 2, create=True), patch.object(w.fcntl, 'F_SEAL_GROW', 4, create=True), \
             patch.object(w.fcntl, 'F_SEAL_SHRINK', 8, create=True), patch.object(w.fcntl, 'F_SEAL_SEAL', 16, create=True):
            with w.gateway_credential_source(value, 'office') as prop:
                self.assertNotIn('secret', prop)
                self.assertTrue(prop.startswith('LoadCredential=auditctl-gateway:/proc/'))
                self.assertEqual(json.loads(write.call_args.args[1]), value)
            close.assert_called_once_with(123)

    def test_start_passes_only_anonymous_reference_to_systemd(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / ('run-' + '1' * 32)
            path.mkdir()
            w.atomic_json(path / 'job.json', {'backend': 'gateway', 'gateway_name': 'office',
                'worker': '/trusted/worker.py', 'status': 'uploaded', 'timeout_seconds': 60})
            value = {'name': 'office', 'base_url': 'https://office.example/v1', 'token': 'private-token'}
            with patch.object(w.os, 'getuid', return_value=1000), patch.object(w, 'run_path', return_value=path), \
                 patch.object(w, 'doctor'), patch.object(w, 'resource_probe'), \
                 patch.object(w, 'gateway_credential_source', return_value=nullcontext('LoadCredential=auditctl-gateway:/proc/123/fd/4')), \
                 patch.object(w, 'bounded_process', return_value={'exit_code': 0, 'blocker': None, 'output': ''}) as process:
                job = w.rpc({'action': 'start', 'run_id': path.name, 'gateway_credential': value})
                self.assertEqual(job['status'], 'queued')
                args = process.call_args.args[0]
                self.assertIn('--property=LoadCredential=auditctl-gateway:/proc/123/fd/4', args)
                self.assertNotIn('private-token', json.dumps(args))
                self.assertNotIn('private-token', json.dumps(process.call_args.kwargs))
                self.assertNotIn('private-token', (path / 'job.json').read_text())
                self.assertNotIn('gateway_credential', job)

    def test_runtime_directory_requires_memory_backing(self):
        runtime = Path('/run/credentials/test')
        with patch.dict(w.os.environ, {'CREDENTIALS_DIRECTORY': str(runtime)}), \
             patch.object(w.Path, 'resolve', return_value=runtime), \
             patch.object(w.Path, 'read_text', return_value='1 0 0:1 / / rw - ext4 /dev/root rw'):
            with self.assertRaisesRegex(ValueError, 'memory-backed'):
                w.credential_directory()
        with patch.dict(w.os.environ, {'CREDENTIALS_DIRECTORY': str(runtime)}), \
             patch.object(w.Path, 'resolve', return_value=runtime), \
             patch.object(w.Path, 'read_text', return_value='1 0 0:1 / / rw - ext4 /dev/root rw\n2 1 0:2 / /run rw - tmpfs tmpfs rw'):
            self.assertEqual(w.credential_directory(), runtime)

    def test_http_error_does_not_expose_gateway_body(self):
        error = urllib.error.HTTPError('https://example', 401, 'secret', {}, io.BytesIO(b'private-test-token'))
        with patch.object(w.urllib.request, 'build_opener') as opener:
            opener.return_value.open.side_effect = error
            with self.assertRaisesRegex(ValueError, '^Gateway HTTP 401$'):
                w.gateway_request(('https://example', 'secret', None), {}, 10)

    def test_backend_routes_without_codex(self):
        with patch.object(w, 'state', return_value={'backend': 'gateway', 'worker': '/worker.py'}), \
             patch.object(w, 'codex_args', side_effect=AssertionError('Codex must not run')):
            command = w.agent_args(Path('/run'), 'agent-' + '1' * 32)
            self.assertEqual(command[:4], ['/usr/bin/python3', '/worker.py', '--gateway', '/run'])
            self.assertIn('--probe', w.agent_args(Path('/run'), with_tools=False))
            with patch.object(w, 'check_runtime_versions', return_value={}), \
                 patch.object(w, 'gateway_config'), patch.object(w, 'read_regular'), \
                 patch.object(w, 'skill_root', return_value=Path('/skill')):
                self.assertEqual(w.runtime_check(Path('/run'))['backend'], 'gateway')

    def test_preflight_failure_and_cancellation(self):
        with patch.object(w, 'state', return_value={'backend': 'gateway', 'worker': '/worker.py'}), \
             patch.object(w, 'remaining_seconds', return_value=60), patch.object(w, 'update') as update, \
             patch.object(w, 'bounded_process', return_value={'exit_code': 1, 'blocker': None,
                'output': json.dumps({'type': 'auditctl.gateway_error', 'message': 'Gateway HTTP 401'})}):
            with self.assertRaisesRegex(w.AuditFailure, 'Gateway HTTP 401'):
                w.authentication_preflight(Path('/run'))
            self.assertEqual(update.call_args.kwargs['auth_preflight']['status'], 'failed')
        with patch.object(w, 'gateway_config'), \
             patch.object(w, 'state', return_value={'cancel_requested': True}), \
             patch.object(w, 'gateway_request') as request:
            with self.assertRaises(w.UserCancelled):
                w.gateway_loop(Path('/run'), 'coordinator', 'test')
            request.assert_not_called()

    def test_network_failure_and_response_limit(self):
        with patch.object(w.urllib.request, 'build_opener') as opener:
            opener.return_value.open.side_effect = urllib.error.URLError('private detail')
            with self.assertRaisesRegex(ValueError, '^Gateway connection failed or timed out$'):
                w.gateway_request(('https://example', 'secret', None), {}, 1)
        with patch.object(w.urllib.request, 'build_opener') as opener:
            response = opener.return_value.open.return_value.__enter__.return_value
            response.read.return_value = b'x' * (4 * 1024 * 1024 + 1)
            with self.assertRaisesRegex(ValueError, 'exceeded limit'):
                w.gateway_request(('https://example', 'secret', None), {}, 1)

    def test_redirect_rejected(self):
        self.assertIsNone(w.NoGatewayRedirect().redirect_request(None, None, 302, '', {}, 'https://other'))


if __name__ == '__main__':
    unittest.main()
