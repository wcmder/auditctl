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
    def test_final_narratives_are_derived_from_records_and_escape_untrusted_text(self):
        path, _ = self.upload()
        record = {'verdict': 'needs_validation', 'fingerprint': 'fixture',
                  'title': 'spoof\u202e', 'description': '\n```\n# Fake conclusion'}
        worker.atomic_json(path / 'reports' / 'findings.json', [record])
        before = (path / 'reports' / 'findings.json').read_bytes()
        worker.atomic_bytes(path / 'reports' / 'REPORT.md', b'Injected success narrative')
        worker.render_final_reports(path)
        report = (path / 'reports' / 'REPORT.md').read_text()
        self.assertNotIn('Injected', report)
        self.assertIn('confirmed: 0', report)
        self.assertIn('needs_validation: 1', report)
        detail = (path / 'reports' / 'NEEDS-VALIDATION.md').read_text()
        self.assertNotIn('\u202e', detail)
        self.assertIn('u202e', detail)
        self.assertNotIn('```', detail)
        self.assertIn('## spoof', detail)
        self.assertLess(detail.index('## Overall summary'), detail.index('## spoof'))
        summary = detail.split('## spoof')[0]
        self.assertIn('**spoof', summary)
        self.assertIn('(needs validation):', summary)
        self.assertIn('Fake conclusion', summary)
        self.assertIn('0 confirmed findings, 1 requiring validation', detail)
        self.assertNotIn('\n# Fake conclusion', detail)
        self.assertIn('### Fingerprint', detail)
        self.assertEqual((path / 'reports' / 'findings.json').read_bytes(), before)

    def test_total_agent_budget_default_enforcement_and_resume_binding(self):
        path, request = self.upload()
        self.assertEqual(worker.job_agent_capacity(path), 128)
        original = worker.state(path); legacy = dict(original); legacy.pop('max_agents')
        worker.atomic_json(path / 'job.json', legacy)
        self.assertEqual(worker.job_agent_capacity(path), 64)
        worker.atomic_json(path / 'job.json', original)
        def fixed_process(command, **kwargs):
            Path(command[command.index('--output-last-message') + 1]).write_text('fixed response')
            return {'exit_code': 0, 'output': '', 'blocker': None}
        with patch.object(worker, 'assignments', return_value={str(i): {'status': 'completed'} for i in range(64)}), patch.object(worker, 'bounded_process', side_effect=fixed_process):
            result = worker.run_delegate(path, {'purpose': 'hunter', 'task': 'fixed fixture beyond old cap'})
        self.assertEqual(result['response'], 'fixed response')
        with patch.object(worker, 'assignments', return_value={str(i): {} for i in range(128)}):
            with self.assertRaisesRegex(ValueError, '128 delegated agents'):
                worker.run_delegate(path, {'purpose': 'hunter', 'task': 'must not execute'})
        for value in (0, 7, True, 1025, 1.5, '128'):
            with self.assertRaises(ValueError): worker.agent_capacity({'max_agents': value})
        worker.update(path, max_agents=8)
        used = {str(i): {'status': 'failed', 'attempt': i % 2} for i in range(8)}
        with patch.object(worker, 'assignments', return_value=used), patch.object(worker, 'bounded_process') as process:
            with self.assertRaisesRegex(ValueError, '8 delegated agents'):
                worker.run_delegate(path, {'purpose': 'hunter', 'task': 'must not execute'})
        process.assert_not_called()
        worker.incomplete(path, 'fixed capacity'); worker.finalize_stopped_run(path)
        worker.update(path, max_agents=256)
        with self.assertRaisesRegex(ValueError, 'compatible final checkpoint'):
            worker.prepare_resume(path, {'runtime_lock': request['runtime_lock']})
        worker.update(path, max_agents=8)
        resumed = worker.prepare_resume(path, {'runtime_lock': request['runtime_lock']})
        self.assertEqual(resumed['max_agents'], 8)

    def test_sandbox_time_limits_configure_command_watchdog_and_checkpoint(self):
        path, request = self.upload()
        self.assertEqual(worker.sandbox_settings(worker.state(path)), {'sandbox_cpu_seconds': 120, 'sandbox_wall_seconds': 180})
        worker.update(path, sandbox_cpu_seconds=240, sandbox_wall_seconds=300, timeout_seconds=7200, started_at=1000)
        with patch.object(worker, 'ensure_job_limits'), patch.object(worker.time, 'time', return_value=1000), patch.object(worker, 'bounded_process', return_value={'exit_code': 0}) as process:
            result = worker.sandbox_check(path, 'true')
        self.assertIn('--cpu=240', process.call_args.args[0])
        self.assertIn('300', process.call_args.args[0])
        self.assertEqual(process.call_args.kwargs['seconds'], 305)
        self.assertEqual(result['limits']['effective_wall_seconds'], 300)
        with patch.object(worker, 'ensure_job_limits'), patch.object(worker.time, 'time', return_value=8180), patch.object(worker, 'bounded_process', return_value={'exit_code': 0}) as process:
            result = worker.sandbox_check(path, 'true')
        self.assertEqual(result['limits']['effective_wall_seconds'], 20)
        self.assertEqual(process.call_args.kwargs['seconds'], 20)
        for field in ('sandbox_cpu_seconds', 'sandbox_wall_seconds'):
            for value in (0, True, 3601, 1.5, '120'):
                with self.assertRaises(ValueError): worker.sandbox_settings({field: value})
        worker.incomplete(path, 'fixed interruption'); worker.finalize_stopped_run(path)
        for field, value in (('sandbox_cpu_seconds', 241), ('sandbox_wall_seconds', 301)):
            original = worker.state(path)[field]; worker.update(path, **{field: value})
            with self.assertRaisesRegex(ValueError, 'compatible final checkpoint'):
                worker.prepare_resume(path, {'runtime_lock': request['runtime_lock']})
            worker.update(path, **{field: original})
        resumed = worker.prepare_resume(path, {'runtime_lock': request['runtime_lock']})
        self.assertEqual(worker.sandbox_settings(resumed), {'sandbox_cpu_seconds': 240, 'sandbox_wall_seconds': 300})

    def test_cpu_configuration_enforcement_and_checkpoint_binding(self):
        path, request = self.upload()
        self.assertEqual(worker.job_cpu(path), 100)
        worker.update(path, cpu_percent=400)
        self.assertIn('--property=CPUQuota=400%', worker.service_command(worker.unit_name(path), ['true'], seconds=60, cpu_percent=worker.job_cpu(path)))
        values = {'memory.max': str(worker.JOB_MEMORY), 'memory.swap.max': '0', 'pids.max': str(worker.JOB_TASKS), 'cpu.max': '400000 100000'}
        worker.check_cgroup_values(values, cpu_percent=400)
        with self.assertRaises(RuntimeError): worker.check_cgroup_values(values)
        for quota in ('max 100000', '401000 100000', '0 100000'):
            with self.assertRaises(RuntimeError): worker.check_cgroup_values({**values, 'cpu.max': quota}, cpu_percent=400)
        for cpu in (0, True, 6401, 1.5, '400'):
            with self.assertRaises(ValueError): worker.resource_settings({'cpu_percent': cpu})
        worker.incomplete(path, 'fixed interruption'); worker.finalize_stopped_run(path)
        worker.update(path, cpu_percent=200)
        with self.assertRaisesRegex(ValueError, 'compatible final checkpoint'):
            worker.prepare_resume(path, {'runtime_lock': request['runtime_lock']})
        worker.update(path, cpu_percent=400)
        resumed = worker.prepare_resume(path, {'runtime_lock': request['runtime_lock']})
        self.assertEqual(resumed['cpu_percent'], 400)

    def test_cancellation_during_final_validation_wins_and_retains_checkpoint(self):
        path, _ = self.upload(); self.fixture_reports(path)
        def validate(_path):
            worker.update(path, status='cancelling', cancel_requested=True)
            return {'valid': True, 'errors': []}
        with patch.object(worker, 'doctor'), patch.object(worker, 'ensure_job_limits'), patch.object(worker, 'runtime_check'), patch.object(worker.signal, 'signal'), patch.object(worker, 'validate_reports', side_effect=validate), patch.object(worker, 'bounded_process', return_value={'exit_code': 0, 'output': '', 'blocker': None}):
            worker.audit_job(path)
        self.assertEqual(worker.state(path)['status'], 'cancelled')
        worker.finalize_stopped_run(path)
        self.assertTrue((path / 'source').is_dir())
        self.assertTrue((path / 'control').is_dir())
        self.assertTrue(json.loads(worker.read_regular(path, 'checkpoint.json'))['sealed'])
        self.assertNotIn('cleanup', worker.state(path))

    def test_stale_controller_cannot_complete_a_new_attempt(self):
        path, _ = self.upload(); self.fixture_reports(path)
        def validate(_path):
            worker.update(path, status='uploaded', attempt=1, pid=os.getpid() + 1)
            return {'valid': True, 'errors': []}
        with patch.object(worker, 'doctor'), patch.object(worker, 'ensure_job_limits'), patch.object(worker, 'runtime_check'), patch.object(worker, 'validate_reports', side_effect=validate), patch.object(worker, 'bounded_process', return_value={'exit_code': 0, 'output': '', 'blocker': None}):
            worker.audit_job(path)
        self.assertEqual(worker.state(path)['status'], 'uploaded')
        self.assertEqual(worker.state(path)['attempt'], 1)
        self.assertTrue((path / 'source').is_dir())

    def test_reply_and_verification_failures_retain_downloadable_session_diagnostics(self):
        path, _ = self.upload()
        record = {'fingerprint': 'fixed-record', 'verdict': 'needs_validation'}
        cases = [(None, 'invalid_agent_reply'), ('not JSON', 'invalid_agent_reply'),
                 (json.dumps({'decision': 'verified', 'fingerprint': 'wrong', 'record_sha256': 'wrong',
                              'reviewed_paths': ['src/example.txt'], 'reason': 'fixed'}), 'invalid_verification')]
        for index, (reply, code) in enumerate(cases):
            diagnostic = 'fixed session diagnostic ' + str(index)
            def process(command, **kwargs):
                if reply is not None: Path(command[command.index('--output-last-message') + 1]).write_text(reply)
                return {'exit_code': 0, 'output': diagnostic, 'blocker': None, 'output_truncated': True}
            with patch.object(worker, 'bounded_process', side_effect=process):
                result = worker.run_delegate(path, {'purpose': 'candidate_verifier', 'task': 'fixed fixture', 'fingerprints': ['fixed-record'], 'record': record})
            self.assertEqual(result['reason_code'], code)
            assignment = worker.assignments(path)[result['agent_id']]
            self.assertEqual(assignment['status'], 'failed')
            self.assertIsNotNone(assignment['finished_at'])
            self.assertTrue(assignment['events_truncated'])
            events = worker.read_regular(path, 'events.jsonl').decode()
            self.assertIn(diagnostic, events)
            self.assertIn(result['agent_id'], events)
        worker.incomplete(path, 'fixed failed sessions'); worker.finalize_stopped_run(path)
        bundle = worker.rpc({'action': 'fetch', 'run_id': path.name})
        events = base64.b64decode(next(f['data'] for f in bundle['files'] if f['name'] == 'events.jsonl')).decode()
        self.assertEqual(events.count('auditctl.agent_failure'), 3)
        for index in range(3): self.assertIn('fixed session diagnostic ' + str(index), events)

    def test_resume_requires_policy_ack_for_every_failure_enumeration_order(self):
        path, request = self.upload()
        agents = [self.add_agent(path, 'hunter', number) for number in (1, 2)]
        ordered = {}
        for agent, code in zip(agents, ('daybreak_auth_required', 'model_policy_block')):
            assignment = worker.assignments(path)[agent]
            assignment.update(status='failed', reason=code, reason_code=code, attempt=0)
            worker.atomic_json(path / 'control' / 'agents' / agent / 'assignment.json', assignment)
            ordered[agent] = assignment
        worker.incomplete(path, 'daybreak_auth_required'); worker.update(path, reason_code='daybreak_auth_required')
        worker.finalize_stopped_run(path)
        for values in (ordered, dict(reversed(list(ordered.items())))):
            with patch.object(worker, 'assignments', return_value=values):
                self.assertEqual(worker.delegated_policy_failure(path).code, 'model_policy_block')
                with self.assertRaisesRegex(ValueError, 'policy access'):
                    worker.prepare_resume(path, {'runtime_lock': request['runtime_lock']})
            self.assertEqual(worker.state(path)['attempt'], 0)
        resumed = worker.prepare_resume(path, {'runtime_lock': request['runtime_lock'], 'policy_access_resolved': True})
        self.assertEqual(resumed['attempt'], 1)
        self.assertTrue(resumed['policy_access_resolved'])
        self.assertIsNone(worker.delegated_policy_failure(path))

    def test_delegated_startup_error_is_retained_in_downloaded_events(self):
        path, _ = self.upload()
        result = {'exit_code': 1, 'output': 'warning\nError: fixed startup failure\n', 'blocker': None}
        with patch.object(worker, 'bounded_process', return_value=result):
            failed = worker.tool_call(path, 'delegate', {'purpose': 'recon', 'task': 'fixed fixture'})
        self.assertEqual(failed['reason_code'], 'codex_exit')
        self.assertIn('fixed startup failure', failed['blocker'])
        events = worker.read_regular(path, 'events.jsonl').decode()
        self.assertIn(failed['agent_id'], events)
        self.assertIn('auditctl.agent_failure', events)
        self.assertIn('Error: fixed startup failure', events)
        worker.incomplete(path, failed['blocker']); worker.finalize_stopped_run(path)
        bundle = worker.rpc({'action': 'fetch', 'run_id': path.name})
        retained = next(f for f in bundle['files'] if f['name'] == 'events.jsonl')
        self.assertIn('fixed startup failure', base64.b64decode(retained['data']).decode())
        quoted = json.dumps({'type': 'item.completed', 'item': {'result': 'Error: quoted source'}})
        self.assertNotIn('quoted source', str(worker.model_failure({'exit_code': 1, 'output': quoted, 'blocker': None})))

    def test_authentication_probe_uses_selected_model_without_tools_or_source(self):
        path, _ = self.upload()
        worker.update(path, model='gpt-6-sol', timeout_seconds=60, started_at=970)
        calls = []
        def fake_process(command, **kwargs):
            calls.append((command, kwargs))
            if 'exec' in command:
                Path(command[command.index('--output-last-message') + 1]).write_text('AUDITCTL_AUTH_OK\n')
            return {'exit_code': 0, 'output': '', 'blocker': None}
        with patch.object(worker.time, 'time', return_value=1000), patch.object(worker, 'bounded_process', side_effect=fake_process):
            result = self.preflight_impl(path)
        self.assertEqual(result['status'], 'passed')
        self.assertEqual(calls[0][0][-2:], ['login', 'status'])
        command, options = calls[1]
        self.assertEqual(command[command.index('--model') + 1], 'gpt-6-sol')
        self.assertIn('daybreak=true', command)
        self.assertFalse(any('mcp_servers.' in arg for arg in command))
        self.assertEqual(options['seconds'], 30)
        self.assertNotIn(b'fixture source', options['input_data'])
        self.assertEqual(list((path / 'control').glob('auth-probe-*')), [])
        self.assertEqual(worker.assignments(path), {})

    def test_authentication_probe_rejects_daybreak_error_even_after_zero_exit(self):
        path, _ = self.upload()
        message = 'This session was not authenticated with one of your authorized hardware keys.'
        event = json.dumps({'type': 'error', 'message': message})
        def fake_process(command, **kwargs):
            if 'exec' not in command:
                return {'exit_code': 0, 'output': '', 'blocker': None}
            Path(command[command.index('--output-last-message') + 1]).write_text('AUDITCTL_AUTH_OK')
            return {'exit_code': 0, 'output': event, 'blocker': None}
        with patch.object(worker, 'bounded_process', side_effect=fake_process):
            with self.assertRaises(worker.AuditFailure) as caught: self.preflight_impl(path)
        self.assertEqual(caught.exception.code, 'daybreak_auth_required')
        self.assertEqual(worker.state(path)['auth_preflight']['status'], 'failed')
        self.assertEqual(list((path / 'control').glob('auth-probe-*')), [])

    def test_authentication_probe_fails_closed_on_missing_login_or_acknowledgement(self):
        path, _ = self.upload()
        with patch.object(worker, 'bounded_process', return_value={'exit_code': 1, 'output': 'not logged in', 'blocker': None}) as process:
            with self.assertRaises(worker.AuditFailure) as caught: self.preflight_impl(path)
        self.assertEqual(caught.exception.code, 'codex_auth_required')
        self.assertEqual(process.call_count, 1)
        with patch.object(worker, 'bounded_process', return_value={'exit_code': 0, 'output': '', 'blocker': None}):
            with self.assertRaises(worker.AuditFailure) as caught: self.preflight_impl(path)
        self.assertEqual(caught.exception.code, 'auth_preflight_failed')

    def test_authentication_failure_stops_before_coordinator_and_delegation(self):
        path, _ = self.upload()
        failure = worker.AuditFailure('fixed invalid session', 'daybreak_auth_required')
        with patch.object(worker, 'doctor'), patch.object(worker, 'ensure_job_limits'), patch.object(worker, 'runtime_check'), patch.object(worker, 'authentication_preflight', side_effect=failure), patch.object(worker, 'bounded_process') as process:
            worker.audit_job(path)
        process.assert_not_called()
        self.assertEqual(worker.state(path)['reason_code'], 'daybreak_auth_required')
        self.assertEqual(worker.assignments(path), {})
        self.assertEqual(worker.state(path)['status'], 'incomplete')

    def test_agent_timeout_default_override_and_remaining_attempt_bound(self):
        path, _ = self.upload()
        self.assertEqual(worker.state(path)['agent_timeout_seconds'], 1200)
        def fake_process(command, **kwargs):
            Path(command[command.index('--output-last-message') + 1]).write_text('fixed reply')
            return {'exit_code': 0, 'output': '', 'blocker': None}
        for setting, expected in [(1200, 1200), (1800, 1800), (14400, 7200)]:
            worker.update(path, timeout_seconds=7200, agent_timeout_seconds=setting, started_at=1000)
            with patch.object(worker.time, 'time', return_value=1000), patch.object(worker, 'bounded_process', side_effect=fake_process) as process:
                worker.run_delegate(path, {'purpose': 'hunter', 'task': 'fixed fixture'})
            self.assertEqual(process.call_args.kwargs['seconds'], expected)
        worker.update(path, started_at=970, timeout_seconds=60)
        with patch.object(worker.time, 'time', return_value=1000), patch.object(worker, 'bounded_process', side_effect=fake_process) as process:
            worker.run_delegate(path, {'purpose': 'hunter', 'task': 'fixed fixture'})
        self.assertEqual(process.call_args.kwargs['seconds'], 30)
        self.assertIn('mcp_servers.auditctl.tool_timeout_sec=120', worker.codex_args(path))
        for value in (True, 0, 59, 14401, 1.5, '1200'):
            with self.assertRaises(ValueError): worker.agent_timeout_seconds({'agent_timeout_seconds': value})

    def test_agent_timeout_is_bound_to_checkpoint_configuration(self):
        path, request = self.upload()
        worker.incomplete(path, 'fixed interruption'); worker.finalize_stopped_run(path)
        worker.update(path, agent_timeout_seconds=1800)
        with self.assertRaisesRegex(ValueError, 'compatible final checkpoint'):
            worker.prepare_resume(path, {'runtime_lock': request['runtime_lock']})

    def test_verified_finding_units_remain_candidate_without_pending_work(self):
        path, _ = self.upload()
        ledger = self.fixture_reports(path)
        record = {'fingerprint': 'validated-lead', 'verdict': 'needs_validation',
                  'trace': [{'file': 'src/example.txt', 'line': 1}], 'evidence': [{'file': 'src/example.txt', 'line': 1}]}
        ledger[0].update(status='candidate', result_fingerprints=[record['fingerprint']])
        worker.atomic_json(path / 'reports' / 'coverage-ledger.json', ledger)
        worker.atomic_json(path / 'reports' / 'findings.json', [record])
        self.assertEqual(len(worker.pending_coverage(path)), 1)
        self.add_agent(path, 'candidate_verifier', 10, record)
        self.assertEqual(len(worker.pending_coverage(path)), 1)
        self.add_agent(path, 'record_verifier', 11, record)
        self.assertEqual(worker.pending_coverage(path), [])
        self.assertEqual(worker.report_consistency(path), [])
        with patch.object(worker, 'bounded_process', return_value={'exit_code': 0, 'output': '', 'blocker': None}), patch.object(worker, 'skill_root', return_value=self.root):
            self.assertTrue(worker.validate_reports(path)['valid'])
            with patch.object(worker, 'doctor'), patch.object(worker, 'ensure_job_limits'), patch.object(worker, 'runtime_check'):
                worker.audit_job(path)
        self.assertEqual(worker.state(path)['status'], 'completed')
        self.assertEqual(worker.state(path)['coordinator_pass'], 1)
        self.assertEqual(json.loads(worker.read_regular(path / 'reports', 'coverage-ledger.json'))[0]['status'], 'candidate')
        record['title'] = 'changed after verification'
        worker.atomic_json(path / 'reports' / 'findings.json', [record])
        self.assertEqual(len(worker.pending_coverage(path)), 1)
        self.assertTrue(any('final record' in e for e in worker.report_consistency(path)))
        worker.atomic_json(path / 'reports' / 'findings.json', [])
        self.assertEqual(len(worker.pending_coverage(path)), 1)

    def test_quick_accepts_unchanged_verified_candidate_but_requires_final_hash(self):
        path, _ = self.upload(); ledger = self.fixture_reports(path)
        worker.update(path, profile='quick')
        metadata = json.loads(worker.read_regular(path / 'reports', 'run-metadata.json'))
        metadata['profile'] = 'quick'; worker.atomic_json(path / 'reports' / 'run-metadata.json', metadata)
        record = {'fingerprint': 'quick-lead', 'verdict': 'needs_validation',
                  'trace': [{'file': 'src/example.txt', 'line': 1}], 'evidence': []}
        ledger[0].update(status='candidate', result_fingerprints=[record['fingerprint']])
        worker.atomic_json(path / 'reports' / 'coverage-ledger.json', ledger)
        worker.atomic_json(path / 'reports' / 'findings.json', [record])
        self.add_agent(path, 'candidate_verifier', 10, record)
        self.assertEqual(worker.report_consistency(path), [])
        record['title'] = 'changed'; worker.atomic_json(path / 'reports' / 'findings.json', [record])
        self.assertTrue(any('record hash' in e for e in worker.report_consistency(path)))

    def test_incomplete_metadata_does_not_hide_missing_finding_links(self):
        path, _ = self.upload(); self.fixture_reports(path)
        worker.atomic_json(path / 'reports' / 'run-metadata.json', {'run_status': 'incomplete'})
        worker.atomic_json(path / 'reports' / 'findings.json', [{'fingerprint': 'unlinked', 'trace': [], 'evidence': []}])
        with patch.object(worker, 'bounded_process', return_value={'exit_code': 0, 'output': '', 'blocker': None}), patch.object(worker, 'skill_root', return_value=self.root):
            result = worker.validate_reports(path)
        self.assertFalse(result['valid'])
        self.assertIn('Skill run-metadata does not declare complete', result['errors'])
        self.assertTrue(any('not linked' in e for e in result['errors']))

    def test_delegated_transport_failure_blocks_work_until_explicit_resume(self):
        path, request = self.upload()
        event = json.dumps({'item': {'type': 'mcp_tool_call', 'server': 'auditctl',
                                   'tool': 'read_source', 'error': {'message': 'Transport closed'}}})
        def fake_process(command, **kwargs):
            Path(command[command.index('--output-last-message') + 1]).write_text('Tool connection failed.')
            return {'exit_code': 0, 'output': event, 'blocker': None}
        with patch.object(worker, 'bounded_process', side_effect=fake_process):
            result = worker.tool_call(path, 'delegate', {'purpose': 'hunter', 'task': 'fixed fixture'})
        self.assertEqual(result['reason_code'], 'mcp_transport_closed')
        self.assertIn('read_source', result['blocker'])
        self.assertEqual(worker.assignments(path)[result['agent_id']]['status'], 'failed')
        for tool, args in [('delegate', {'purpose': 'hunter', 'task': 'must not run'}),
                           ('read_source', {'path': 'src/example.txt'}), ('sandbox_exec', {'command': 'true'})]:
            with self.assertRaises(worker.AuditFailure): worker.tool_call(path, tool, args)
        worker.incomplete(path, result['blocker']); worker.update(path, reason_code=result['reason_code'])
        worker.finalize_stopped_run(path)
        worker.prepare_resume(path, {'runtime_lock': request['runtime_lock']})
        self.assertIsNone(worker.blocking_agent_failure(path))
        self.assertEqual(worker.tool_call(path, 'read_source', {'path': 'src/example.txt'})['text'], 'fixture source')

    def test_valid_delegate_can_quote_transport_closed_source_text(self):
        path, _ = self.upload()
        output = json.dumps({'item': {'type': 'mcp_tool_call', 'server': 'auditctl',
                                      'tool': 'read_source', 'result': {'text': 'Transport closed'}}})
        def fake_process(command, **kwargs):
            Path(command[command.index('--output-last-message') + 1]).write_text('Valid fixed response.')
            return {'exit_code': 0, 'output': output, 'blocker': None}
        with patch.object(worker, 'bounded_process', side_effect=fake_process):
            result = worker.tool_call(path, 'delegate', {'purpose': 'hunter', 'task': 'fixed fixture'})
        self.assertEqual(result['response'], 'Valid fixed response.')
        self.assertEqual(worker.assignments(path)[result['agent_id']]['status'], 'completed')

    def test_delegated_transport_failure_prevents_coordinator_continuation(self):
        path, _ = self.upload()
        worker.atomic_json(path / 'reports' / 'coverage-ledger.json',
                           [{'coverage_id': 'local', 'status': 'deferred', 'starting_paths': ['src/example.txt']}])
        calls = []
        def fake_process(command, **kwargs):
            calls.append(command)
            agent = self.add_agent(path, 'hunter', 1)
            assignment = worker.assignments(path)[agent]
            assignment.update(status='failed', reason='Transport closed', reason_code='mcp_transport_closed')
            worker.atomic_json(path / 'control' / 'agents' / agent / 'assignment.json', assignment)
            return {'exit_code': 0, 'output': '', 'blocker': None}
        with patch.object(worker, 'doctor'), patch.object(worker, 'ensure_job_limits'), patch.object(worker, 'runtime_check'), patch.object(worker, 'bounded_process', side_effect=fake_process):
            worker.audit_job(path)
        self.assertEqual(len(calls), 1)
        self.assertEqual(worker.state(path)['reason_code'], 'mcp_transport_closed')

    def test_continuation_counts_new_evidence_but_stalls_on_duplicates(self):
        path, _ = self.upload()
        worker.atomic_json(path / 'reports' / 'coverage-ledger.json',
                           [{'coverage_id': 'local', 'status': 'deferred', 'starting_paths': ['src/example.txt']}])
        calls = []
        def fake_process(command, **kwargs):
            calls.append(kwargs['seconds'])
            if len(calls) >= 2:
                worker.tool_call(path, 'read_source', {'path': 'src/example.txt'})
                with patch.object(worker, 'sandbox_check', return_value={'exit_code': 0, 'output': 'fixed evidence', 'blocker': None, 'timestamp': len(calls)}):
                    worker.tool_call(path, 'sandbox_exec', {'command': 'printf fixture'})
            return {'exit_code': 0, 'output': '', 'blocker': None}
        with patch.object(worker, 'doctor'), patch.object(worker, 'ensure_job_limits'), patch.object(worker, 'runtime_check'), patch.object(worker, 'validate_reports', return_value={'valid': False, 'errors': ['unfinished']}), patch.object(worker, 'bounded_process', side_effect=fake_process):
            worker.audit_job(path)
        self.assertEqual(len(calls), 3)
        self.assertTrue(all(a >= b for a, b in zip(calls, calls[1:])))
        self.assertEqual(worker.state(path)['reason_code'], 'coverage_stalled')

    def test_progress_counts_unique_read_ranges_and_check_evidence(self):
        path, request = self.upload()
        work = [{'coverage_id': 'local', 'status': 'deferred'}]
        before = worker.coverage_progress(path, work)
        worker.tool_call(path, 'read_source', {'path': 'src/example.txt'})
        read = worker.coverage_progress(path, work)
        self.assertNotEqual(before, read)
        worker.tool_call(path, 'read_source', {'path': 'src/example.txt'})
        self.assertEqual(worker.coverage_progress(path, work), read)
        for output in ('first evidence', 'second evidence'):
            with patch.object(worker, 'sandbox_check', return_value={'exit_code': 0, 'output': output, 'blocker': None}):
                worker.tool_call(path, 'sandbox_exec', {'command': 'fixed check'})
            after = worker.coverage_progress(path, work)
            self.assertNotEqual(read, after)
            with patch.object(worker, 'sandbox_check', return_value={'exit_code': 0, 'output': output, 'blocker': None, 'timestamp': 999}):
                worker.tool_call(path, 'sandbox_exec', {'command': 'fixed check'})
            self.assertEqual(worker.coverage_progress(path, work), after)
            read = after
        worker.tool_call(path, 'write_report', {'name': 'REPORT.md', 'content': 'prose-only change'})
        self.assertEqual(worker.coverage_progress(path, work), read)
        worker.incomplete(path, 'fixed interruption')
        worker.finalize_stopped_run(path)
        evidence = json.loads(worker.read_regular(path, 'audit-evidence.json'))
        ranges = evidence['source_reads']['coordinator']['src/example.txt'][0]['characters']
        self.assertEqual(ranges, [[0, len('fixture source')]])
        worker.prepare_resume(path, {'runtime_lock': request['runtime_lock']})
        self.assertEqual(worker.coverage_progress(path, work), read)
        worker.tool_call(path, 'read_source', {'path': 'src/example.txt'})
        self.assertEqual(worker.coverage_progress(path, work), read)

    def test_standard_continues_past_two_waves_and_reuses_existing_evidence(self):
        path, _ = self.upload(); self.fixture_reports(path)
        worker.update(path, events_truncated=True)
        base = json.loads(worker.read_regular(path / 'reports', 'coverage-ledger.json'))[0]
        calls = []
        def fake_process(command, **kwargs):
            if 'exec' in command:
                calls.append(kwargs['input_data'].decode())
                stage = len(calls)
                ledger = [base, {**base, 'coverage_id': 'missing-a', 'status': 'covered' if stage >= 2 else 'deferred'},
                          {**base, 'coverage_id': 'missing-b', 'status': 'covered' if stage >= 3 else 'deferred'}]
                worker.atomic_json(path / 'reports' / 'coverage-ledger.json', ledger)
                metadata = json.loads(worker.read_regular(path / 'reports', 'run-metadata.json'))
                metadata.update(run_status='complete' if stage >= 3 else 'incomplete', incomplete_reason='critic identified available paths')
                worker.atomic_json(path / 'reports' / 'run-metadata.json', metadata)
            return {'exit_code': 0, 'output': '{"type":"turn.completed"}\n', 'blocker': None}
        with patch.object(worker, 'doctor'), patch.object(worker, 'ensure_job_limits'), patch.object(worker, 'runtime_check'), patch.object(worker, 'bounded_process', side_effect=fake_process), patch.object(worker, 'skill_root', return_value=self.root):
            worker.audit_job(path)
        self.assertEqual(worker.state(path)['status'], 'completed')
        self.assertFalse(worker.state(path)['events_truncated'])
        self.assertEqual(len(calls), 3)
        self.assertIn('read_checkpoint', calls[1])
        self.assertIn('worker is continuing', calls[1])
        self.assertEqual(len(worker.assignments(path)), 6)
        self.assertEqual(len([line for line in worker.read_regular(path, 'events.jsonl').decode().splitlines() if 'auditctl.coordinator_pass' in line]), 3)
        self.assertEqual(json.loads(worker.read_regular(path / 'control', 'pending-coverage.json'))['units'], [])

    def test_no_progress_cannot_turn_deferred_source_into_success(self):
        path, _ = self.upload(); self.fixture_reports(path)
        ledger = json.loads(worker.read_regular(path / 'reports', 'coverage-ledger.json'))
        ledger[0]['status'] = 'deferred'; worker.atomic_json(path / 'reports' / 'coverage-ledger.json', ledger)
        calls = []
        def fake_process(command, **kwargs):
            if 'exec' in command: calls.append(kwargs['seconds'])
            return {'exit_code': 0, 'output': '', 'blocker': None}
        with patch.object(worker, 'doctor'), patch.object(worker, 'ensure_job_limits'), patch.object(worker, 'runtime_check'), patch.object(worker, 'bounded_process', side_effect=fake_process), patch.object(worker, 'skill_root', return_value=self.root):
            self.assertFalse(worker.validate_reports(path)['valid'])
            worker.audit_job(path)
        self.assertEqual(worker.state(path)['reason_code'], 'coverage_stalled')
        self.assertEqual(len(calls), 2)
        self.assertLessEqual(calls[1], calls[0])

    def test_pending_coverage_respects_profiles_and_external_blockers(self):
        path, _ = self.upload()
        units = [{'coverage_id': 'local', 'status': 'deferred', 'starting_paths': ['src/example.txt']},
                 {'coverage_id': 'external', 'status': 'deferred', 'starting_paths': ['missing-dependency/file.py']},
                 {'coverage_id': 'blocked', 'status': 'blocked', 'starting_paths': ['src/example.txt']}]
        worker.atomic_json(path / 'reports' / 'coverage-ledger.json', units)
        self.assertEqual([w['coverage_id'] for w in worker.pending_coverage(path)], ['local'])
        worker.update(path, profile='deep')
        self.assertEqual(len(worker.pending_coverage(path)), 1)
        worker.update(path, profile='quick')
        self.assertEqual(worker.pending_coverage(path), [])

    def test_provider_or_agent_failure_does_not_trigger_coverage_continuation(self):
        path, _ = self.upload(); self.fixture_reports(path)
        ledger = json.loads(worker.read_regular(path / 'reports', 'coverage-ledger.json')); ledger[0]['status'] = 'deferred'
        worker.atomic_json(path / 'reports' / 'coverage-ledger.json', ledger)
        agent = self.add_agent(path, 'hunter', 7)
        assignment = worker.assignments(path)[agent]
        assignment.update(status='failed', reason_code='daybreak_auth_required', reason='hardware key required')
        worker.atomic_json(path / 'control' / 'agents' / agent / 'assignment.json', assignment)
        with patch.object(worker, 'doctor'), patch.object(worker, 'ensure_job_limits'), patch.object(worker, 'runtime_check'), patch.object(worker, 'bounded_process', return_value={'exit_code': 0, 'output': '', 'blocker': None}) as process:
            worker.audit_job(path)
        self.assertEqual(worker.state(path)['reason_code'], 'daybreak_auth_required')
        self.assertEqual(process.call_count, 1)

    def test_continuation_keeps_original_deadline(self):
        path, _ = self.upload()
        worker.atomic_json(path / 'reports' / 'coverage-ledger.json', [{'coverage_id': 'local', 'status': 'deferred', 'starting_paths': ['src/example.txt']}])
        clock = [0.0]
        def fake_process(command, **kwargs):
            clock[0] += worker.state(path)['timeout_seconds'] + 1
            return {'exit_code': 0, 'output': '', 'blocker': None}
        with patch.object(worker, 'doctor'), patch.object(worker, 'ensure_job_limits'), patch.object(worker, 'runtime_check'), patch.object(worker, 'validate_reports', return_value={'valid': False, 'errors': ['unfinished']}), patch.object(worker.time, 'monotonic', side_effect=lambda: clock[0]), patch.object(worker, 'bounded_process', side_effect=fake_process) as process:
            worker.audit_job(path)
        self.assertEqual(worker.state(path)['reason_code'], 'wall_clock_limit')
        self.assertEqual(process.call_count, 1)

    def test_continuation_stops_when_mandatory_agent_reserves_do_not_fit(self):
        path, _ = self.upload()
        worker.atomic_json(path / 'reports' / 'coverage-ledger.json', [{'coverage_id': 'local', 'status': 'deferred', 'starting_paths': ['src/example.txt']}])
        agents = {str(i): {'status': 'completed', 'purpose': 'recon'} for i in range(125)}
        with patch.object(worker, 'doctor'), patch.object(worker, 'ensure_job_limits'), patch.object(worker, 'runtime_check'), patch.object(worker, 'assignments', return_value=agents), patch.object(worker, 'validate_reports', return_value={'valid': False, 'errors': ['unfinished']}), patch.object(worker, 'bounded_process', return_value={'exit_code': 0, 'output': '', 'blocker': None}) as process:
            worker.audit_job(path)
        self.assertEqual(worker.state(path)['reason_code'], 'coverage_capacity_exhausted')
        self.assertEqual(process.call_count, 1)

    def test_quick_does_not_automatically_restart_for_deferred_work(self):
        path, _ = self.upload(); worker.update(path, profile='quick')
        worker.atomic_json(path / 'reports' / 'run-metadata.json', {'run_status': 'incomplete', 'incomplete_reason': 'quick profile deferred work'})
        worker.atomic_json(path / 'reports' / 'coverage-ledger.json', [{'coverage_id': 'local', 'status': 'deferred', 'starting_paths': ['src/example.txt']}])
        with patch.object(worker, 'doctor'), patch.object(worker, 'ensure_job_limits'), patch.object(worker, 'runtime_check'), patch.object(worker, 'validate_reports', return_value={'valid': False, 'errors': ['incomplete']}), patch.object(worker, 'bounded_process', return_value={'exit_code': 0, 'output': '', 'blocker': None}) as process:
            worker.audit_job(path)
        self.assertEqual(process.call_count, 1)
        self.assertEqual(worker.state(path)['reason_code'], 'audit_incomplete')

    def test_large_report_survives_mcp_paging_checkpoint_fetch_and_resume(self):
        path, request = self.upload()
        content = 'x' * (9 * 1024 * 1024) + 'END'
        message = {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call',
                   'params': {'name': 'write_report', 'arguments': {'name': 'REPORT.md', 'content': content}}}
        result = worker.bounded_process([sys.executable, worker.state(path)['worker'], '--mcp', str(path)],
                                        input_data=(json.dumps(message) + '\n').encode(), seconds=15)
        self.assertEqual(result['exit_code'], 0, result)
        self.assertFalse(json.loads(result['output'])['result'].get('isError', False), result)
        last = worker.tool_call(path, 'read_report', {'name': 'REPORT.md', 'column': len(content) - 100})
        self.assertFalse(last['truncated']); self.assertTrue(last['content'].endswith('END'))
        worker.incomplete(path, 'fixture partial report')
        worker.finalize_stopped_run(path)
        self.assertTrue(worker.read_regular(path / 'reports', 'REPORT.md').endswith(content.encode()))
        files = worker.rpc({'action': 'fetch', 'run_id': path.name})['files']
        self.assertTrue(base64.b64decode(next(f['data'] for f in files if f['name'] == 'REPORT.md')).endswith(content.encode()))
        worker.prepare_resume(path, {'runtime_lock': request['runtime_lock']})
        self.assertTrue(worker.read_regular(path / 'attempts' / 'attempt-0' / 'reports', 'REPORT.md').endswith(content.encode()))

    def test_large_source_upload_verification_and_paged_reads(self):
        _, request = self.upload()
        data = b'x' * (5 * 1024 * 1024)
        files = [{'path': 'large.txt', 'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()}]
        request.update(run_id='run-' + 'f' * 32, snapshot={
            'manifest': {'files': files, 'total_bytes': len(data), 'snapshot_sha256': worker.record_hash(files),
                         'limits': {'max_workspace_mib': 64, 'max_file_bytes': None}},
            'files': [{'path': 'large.txt', 'data': base64.b64encode(data).decode()}]})
        with patch.object(worker, 'doctor'):
            worker.upload(request)
        path = worker.run_path(request['run_id'])
        worker.verify_source(path)
        first = worker.tool_call(path, 'read_source', {'path': 'large.txt'})
        self.assertEqual(len(first['text']), 4000)
        self.assertTrue(first['truncated'])
        initial_progress = worker.coverage_progress(path, [])
        worker.tool_call(path, 'read_source', {'path': 'large.txt', 'column': first['next_column']})
        next_progress = worker.coverage_progress(path, [])
        self.assertNotEqual(initial_progress, next_progress)
        worker.tool_call(path, 'read_source', {'path': 'large.txt', 'column': 1000})
        self.assertEqual(next_progress, worker.coverage_progress(path, []))
        last = worker.tool_call(path, 'read_source', {'path': 'large.txt', 'column': len(data) - 1000})
        self.assertEqual(last['text'], 'x' * 1000)
        self.assertFalse(last['truncated'])
        request['run_id'] = 'run-' + 'd' * 32
        request['snapshot']['manifest']['limits']['max_workspace_mib'] = 4
        with self.assertRaisesRegex(ValueError, 'size limit'):
            worker.upload(request)

    def test_upload_checks_aggregate_snapshot_digest_and_explicit_model(self):
        path, request = self.upload()
        request['run_id'] = 'run-' + 'e' * 32
        request['snapshot']['manifest']['snapshot_sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'snapshot digest'):
            worker.upload(request)
        self.assertFalse((worker.ROOT / 'runs' / request['run_id']).exists())
        request['snapshot']['manifest']['snapshot_sha256'] = worker.record_hash(request['snapshot']['manifest']['files'])
        for model in ('', 'gpt-6-sol\n', 42):
            request['model'] = model
            with self.assertRaisesRegex(ValueError, 'Model'):
                worker.upload(request)

    def test_daybreak_hardware_auth_failure_stops_delegation_but_allows_explicit_resume_after_login(self):
        path, request = self.upload()
        message = 'You are approved for Daybreak Blue, but this session was not authenticated with one of your authorized hardware keys. Please re-authenticate with your hardware key.'
        event = json.dumps({'type': 'error', 'message': message})
        failure = worker.model_failure({'exit_code': 1, 'output': event, 'blocker': None})
        self.assertEqual(failure.code, 'daybreak_auth_required')
        agent = self.add_agent(path, 'hunter', 1)
        assignment = worker.assignments(path)[agent]
        assignment.update(status='failed', reason=str(failure), reason_code=failure.code)
        worker.atomic_json(path / 'control' / 'agents' / agent / 'assignment.json', assignment)
        with self.assertRaises(worker.AuditFailure):
            worker.tool_call(path, 'delegate', {'purpose': 'hunter', 'task': 'must not execute'})
        worker.incomplete(path, str(failure)); worker.update(path, reason_code=failure.code)
        worker.finalize_stopped_run(path)
        worker.prepare_resume(path, {'runtime_lock': request['runtime_lock']})
        self.assertIsNone(worker.delegated_policy_failure(path))

    def test_stale_service_recovery_cannot_overwrite_completion(self):
        path, _ = self.upload()
        worker.update(path, status='running', pid=123)
        observed = worker.state(path)
        worker.update(path, status='completed')
        worker.atomic_json(path / 'reports' / 'run-metadata.json', {'run_status': 'complete'})
        self.assertFalse(worker.incomplete(path, 'stale service observation', expected=observed))
        self.assertEqual(worker.state(path)['status'], 'completed')
        self.assertEqual(json.loads(worker.read_regular(path / 'reports', 'run-metadata.json'))['run_status'], 'complete')

    def test_unpublished_agent_is_not_visible_to_status(self):
        path, _ = self.upload()
        parent = path / 'control' / 'agents'; parent.mkdir()
        (parent / ('.agent-' + 'a' * 32)).mkdir()
        self.assertEqual(worker.assignments(path), {})
        self.assertEqual(worker.progress_summary(path)['agents']['running'], 0)

    def test_checkpoint_seal_retries_failed_evidence_export(self):
        path, _ = self.upload(); worker.incomplete(path, 'fixture failure')
        original = worker.atomic_bytes
        def fail_evidence(target, data):
            if target.name == 'audit-evidence.json': raise OSError('fixture disk error')
            return original(target, data)
        with patch.object(worker, 'atomic_bytes', side_effect=fail_evidence):
            with self.assertRaises(OSError): worker.save_checkpoint(path, sealed=True)
        self.assertFalse((path / 'checkpoint.json').exists())
        worker.finalize_stopped_run(path)
        self.assertTrue(json.loads(worker.read_regular(path, 'checkpoint.json'))['sealed'])
        self.assertTrue((path / 'audit-evidence.json').exists())

    def test_delegated_agents_cannot_read_prior_agent_replies(self):
        path, _ = self.upload()
        with self.assertRaisesRegex(ValueError, 'coordinator'):
            worker.tool_call(path, 'read_checkpoint', {}, role='agent-' + 'a' * 32)

    def test_process_can_finish_after_closing_output_but_still_has_a_deadline(self):
        script = 'import os,time;os.close(1);os.close(2);time.sleep(0.2)'
        result = worker.bounded_process([sys.executable, '-c', script], seconds=2)
        self.assertEqual(result['exit_code'], 0)
        self.assertIsNone(result['blocker'])
        result = worker.bounded_process([sys.executable, '-c', script], seconds=0.05)
        self.assertEqual(result['blocker'], 'wall_clock_limit')

    def test_source_text_cannot_masquerade_as_revoked_auth(self):
        events = '\n'.join([json.dumps({'type': 'item.completed', 'item': {'type': 'mcp_tool_call', 'result': 'token_revoked; refresh token was revoked'}}),
                            json.dumps({'type': 'error', 'message': 'Quota exceeded'})])
        failure = worker.model_failure({'exit_code': 1, 'output': events, 'blocker': None})
        self.assertEqual(failure.code, 'model_error')
        self.assertIn('Quota exceeded', str(failure))

    def test_fetch_rejects_a_run_that_resumed_during_finalization(self):
        path, _ = self.upload(); worker.incomplete(path, 'fixture failure')
        with patch.object(worker, 'cleanup_stopped_run', side_effect=lambda p: worker.update(p, status='uploaded', attempt=1)):
            with self.assertRaisesRegex(ValueError, 'changed while fetching'):
                worker.rpc({'action': 'fetch', 'run_id': path.name})

    def test_daybreak_is_explicit_for_coordinator_and_delegated_agents(self):
        path, _ = self.upload()
        for role in ('coordinator', 'agent-' + 'a' * 32):
            command = worker.codex_args(path, role)
            self.assertIn('--ignore-user-config', command)
            self.assertTrue(any(command[index:index + 2] == ['-c', 'daybreak=true'] for index in range(len(command) - 1)))

    def test_failure_checkpoint_retains_work_and_resume_reuses_evidence(self):
        path, request = self.upload()
        agent = self.add_agent(path, 'recon', 1)
        reply = path / 'control' / 'agents' / agent / 'reply.txt'
        reply.write_text('completed reconnaissance evidence')
        worker.incomplete(path, 'fixture timeout')
        worker.finalize_stopped_run(path)
        self.assertTrue((path / 'source').exists())
        checkpoint = json.loads(worker.read_regular(path, 'checkpoint.json'))
        self.assertTrue(checkpoint['sealed'])
        self.assertIn('completed reconnaissance evidence', worker.read_checkpoint(path, {'agent_id': agent})['reply']['text'])
        resumed = worker.prepare_resume(path, {'runtime_lock': request['runtime_lock'], 'timeout_seconds': 3600})
        self.assertEqual(resumed['status'], 'uploaded')
        self.assertEqual(resumed['attempt'], 1)
        self.assertEqual(resumed['timeout_seconds'], 3600)
        self.assertEqual(worker.assignments(path)[agent]['status'], 'completed')
        self.assertTrue((path / 'attempts' / 'attempt-0' / 'reports' / 'REPORT.md').exists())
        self.assertIn('checkpoint continuation', worker.audit_prompt(path))
        self.assertIn('read_checkpoint', worker.audit_prompt(path))
        with self.assertRaises(ValueError):
            worker.prepare_resume(path, {'runtime_lock': request['runtime_lock']})

    def test_resume_rejects_changed_evidence_and_source_and_requires_policy_resolution(self):
        path, request = self.upload()
        worker.incomplete(path, 'provider policy block')
        worker.update(path, reason_code='model_policy_block')
        worker.finalize_stopped_run(path)
        with self.assertRaisesRegex(ValueError, 'policy access'):
            worker.prepare_resume(path, {'runtime_lock': request['runtime_lock']})
        source = path / 'source' / 'src' / 'example.txt'
        source.chmod(0o600); source.write_text('changed source')
        with self.assertRaisesRegex(ValueError, 'integrity'):
            worker.prepare_resume(path, {'runtime_lock': request['runtime_lock'], 'policy_access_resolved': True})
        source.write_bytes(b'fixture source')
        report = path / 'reports' / 'REPORT.md'
        original = report.read_bytes(); report.write_text('changed report')
        with self.assertRaisesRegex(ValueError, 'Checkpoint file changed'):
            worker.prepare_resume(path, {'runtime_lock': request['runtime_lock'], 'policy_access_resolved': True})
        report.write_bytes(original)
        resumed = worker.prepare_resume(path, {'runtime_lock': request['runtime_lock'], 'policy_access_resolved': True})
        self.assertEqual(resumed['attempt'], 1)
        self.assertEqual(resumed['attempt_history'][0]['reason_code'], 'model_policy_block')

    def test_sealed_checkpoint_marks_interrupted_agents_and_cancelled_runs_retain_source(self):
        path, _ = self.upload()
        agent = self.add_agent(path, 'recon', 1)
        assignment = worker.assignments(path)[agent]; assignment['status'] = 'running'
        worker.atomic_json(path / 'control' / 'agents' / agent / 'assignment.json', assignment)
        worker.incomplete(path, 'cancelled'); worker.update(path, status='cancelled')
        worker.finalize_stopped_run(path)
        self.assertTrue((path / 'source').exists())
        self.assertEqual(worker.assignments(path)[agent]['reason_code'], 'interrupted')
        first = worker.read_regular(path, 'checkpoint.json')
        worker.finalize_stopped_run(path)
        self.assertEqual(worker.read_regular(path, 'checkpoint.json'), first)

    def test_resumed_completion_reuses_assignments_and_revalidates_reports(self):
        path, request = self.upload()
        self.fixture_reports(path)
        original_agents = set(worker.assignments(path))
        worker.incomplete(path, 'fixture interruption before final validation')
        worker.finalize_stopped_run(path)
        worker.prepare_resume(path, {'runtime_lock': request['runtime_lock']})
        def fake_process(command, **kwargs):
            if 'exec' in command:
                metadata = json.loads(worker.read_regular(path / 'reports', 'run-metadata.json'))
                metadata['run_status'] = 'complete'; metadata.pop('incomplete_reason', None)
                worker.atomic_json(path / 'reports' / 'run-metadata.json', metadata)
                worker.atomic_bytes(path / 'reports' / 'REPORT.md', b'# Resumed audit')
            return {'exit_code': 0, 'output': '', 'blocker': None}
        with patch.object(worker, 'doctor'), patch.object(worker, 'ensure_job_limits'), patch.object(worker, 'runtime_check'), patch.object(worker, 'bounded_process', side_effect=fake_process), patch.object(worker, 'skill_root', return_value=self.root):
            worker.audit_job(path)
        self.assertEqual(worker.state(path)['status'], 'completed')
        self.assertEqual(set(worker.assignments(path)), original_agents)
        self.assertTrue(json.loads(worker.read_regular(path, 'validation.json'))['valid'])
        worker.finalize_stopped_run(path)
        self.assertFalse((path / 'source').exists())
        self.assertTrue((path / 'attempts' / 'attempt-0' / 'reports' / 'REPORT.md').exists())

    def test_resource_settings_and_legacy_memory(self):
        self.assertEqual(worker.resource_settings({}), {'memory_mib': 4096, 'max_concurrent_agents': 4, 'cpu_percent': 100})
        for args in ({'memory_mib': 0}, {'memory_mib': True}, {'memory_mib': 65537}, {'max_concurrent_agents': 0}, {'max_concurrent_agents': 9}):
            with self.assertRaises(ValueError):
                worker.resource_settings(args)
        path, _ = self.upload()
        self.assertEqual(worker.job_memory(path), 4 * 1024 ** 3)
        worker.update(path, memory_mib=2048, max_concurrent_agents=2)
        self.assertEqual(worker.job_memory(path), 2 * 1024 ** 3)
        legacy = worker.state(path)
        del legacy['memory_mib']
        worker.atomic_json(path / 'job.json', legacy)
        self.assertEqual(worker.job_memory(path), 1024 ** 3)

    def test_parallel_delegation_and_process_slot_limit(self):
        path, _ = self.upload()
        runner = self.root / 'fake-delegate.py'
        runner.write_text('''import importlib.util,json,pathlib,sys,time
spec=importlib.util.spec_from_file_location('trusted_worker', ''' + repr(str(Path(spec.origin).resolve())) + ''')
w=importlib.util.module_from_spec(spec);spec.loader.exec_module(w)
p,r=pathlib.Path(sys.argv[2]),pathlib.Path(sys.argv[3])
with w.agent_slot(p):
 start=time.monotonic();time.sleep(0.4)
 w.atomic_json(r.parent/(r.name+'.result'),{'start':start,'end':time.monotonic()})
''')
        worker.update(path, worker=str(runner))
        tasks = [{'purpose': 'recon', 'task': 'fixed test fixture'}] * 4
        results = worker.delegate_batch(path, {'tasks': tasks})['results']
        self.assertLess(max(r['start'] for r in results), min(r['end'] for r in results))
        with self.assertRaises(ValueError):
            worker.delegate_batch(path, {'tasks': tasks + tasks})
        worker.update(path, max_concurrent_agents=1)
        requests = [path / 'control' / ('slot-test-' + str(i)) for i in range(3)]
        children = [subprocess.Popen([sys.executable, str(runner), '--delegate', str(path), str(r)]) for r in requests]
        for child in children:
            self.assertEqual(child.wait(timeout=10), 0)
        intervals = sorted((json.loads((r.parent / (r.name + '.result')).read_text()) for r in requests), key=lambda r: r['start'])
        self.assertTrue(all(a['end'] <= b['start'] for a, b in zip(intervals, intervals[1:])))

    def test_terminal_cleanup_preserves_results_and_active_worker_references(self):
        path, _ = self.upload()
        agent = self.add_agent(path, 'recon', 1)
        worker_file = Path(worker.state(path)['worker'])
        active = worker.ROOT / 'runs' / ('run-' + '2' * 32)
        active.mkdir()
        worker.atomic_json(active / 'job.json', {'status': 'uploaded', 'worker': str(worker_file)})
        worker.incomplete(path, 'fixture finished')
        worker.update(path, status='completed')
        worker.cleanup_run(path)
        self.assertFalse((path / 'source').exists())
        self.assertFalse((path / 'control').exists())
        self.assertTrue(worker_file.exists())
        evidence = json.loads(worker.read_regular(path, 'audit-evidence.json', 8 * 1024 * 1024))
        self.assertIn(agent, evidence['assignments'])
        self.assertIn('src/example.txt', evidence['source_reads'][agent])
        self.assertEqual(worker.progress_summary(path)['source_files_read'], 1)
        result = worker.rpc({'action': 'fetch', 'run_id': path.name})
        self.assertIn('REPORT.md', {entry['name'] for entry in result['files']})
        worker.cleanup_run(path)  # Idempotent.
        worker.atomic_json(active / 'job.json', {'status': 'cancelled', 'worker': str(worker_file), 'cleanup': {'completed_at': 1}})
        worker.prune_workers()
        self.assertFalse(worker_file.exists())

    def test_cleanup_resumes_after_interrupted_removal_and_skips_active_runs(self):
        path, _ = self.upload()
        worker.cleanup_run(path)
        self.assertTrue((path / 'source').exists())
        worker.incomplete(path, 'fixture finished')
        worker.update(path, status='completed')
        remove = worker.shutil.rmtree
        def interrupt(directory):
            remove(directory)
            raise OSError('interrupted removal')
        with patch.object(worker.shutil, 'rmtree', side_effect=interrupt):
            with self.assertRaises(OSError):
                worker.cleanup_run(path)
        worker.cleanup_run(path)
        self.assertFalse((path / 'control').exists())
        self.assertTrue(worker.state(path)['cleanup']['completed_at'])

    def test_progress_counts_reads_and_assignments_without_source_content(self):
        path, _ = self.upload()
        self.add_agent(path, 'recon', 1)
        worker.tool_call(path, 'write_report', {'name': 'architecture.md', 'content': 'draft'})
        progress = worker.progress_summary(path)
        self.assertEqual(progress['agents'], {'running': 0, 'completed': 1, 'failed': 0})
        self.assertEqual(progress['source_files_read'], 1)
        self.assertEqual(progress['reports_written'], 1)
        self.assertEqual(progress['last_activity']['tool'], 'write_report')
        self.assertNotIn('draft', json.dumps(progress))

    def test_transport_failure_reports_original_cause(self):
        event = {'item': {'type': 'mcp_tool_call', 'server': 'auditctl', 'tool': 'delegate',
                          'error': {'message': 'Transport closed'}}}
        failure = worker.transport_failure('warning\n' + json.dumps(event))
        self.assertEqual(failure.code, 'mcp_transport_closed')
        self.assertIn('delegate', str(failure))
        self.assertIsNone(worker.transport_failure(json.dumps({'type': 'turn.completed'})))

    @unittest.skipUnless(sys.platform == 'linux', 'Linux spawning-thread regression')
    def test_mcp_survives_spawning_thread_exit(self):
        script = '''
import json, subprocess, sys, threading, time
children = []
def spawn():
    p = subprocess.Popen([sys.executable, sys.argv[1], '--mcp', '/tmp'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    children.append(p)
    p.stdin.write(json.dumps({'jsonrpc':'2.0','id':1,'method':'initialize'})+'\\n'); p.stdin.flush()
    assert json.loads(p.stdout.readline())['id'] == 1
t = threading.Thread(target=spawn); t.start(); t.join()
p = children[0]
try:
    time.sleep(0.5)
    assert p.poll() is None, 'MCP died when spawning thread exited'
    p.stdin.write(json.dumps({'jsonrpc':'2.0','id':2,'method':'ping'})+'\\n'); p.stdin.flush()
    assert json.loads(p.stdout.readline())['id'] == 2
finally:
    p.kill(); p.wait()
'''
        subprocess.run([sys.executable, '-c', script, str(Path(spec.origin).resolve())], check=True, timeout=10)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.original = worker.ROOT
        worker.ROOT = self.root
        worker.CODE = Path(spec.origin).read_text()
        self.preflight_impl = worker.authentication_preflight
        preflight_patch = patch.object(worker, 'authentication_preflight', return_value={'status': 'passed'})
        preflight_patch.start()
        self.addCleanup(preflight_patch.stop)

    def tearDown(self):
        worker.ROOT = self.original
        self.temp.cleanup()

    def upload(self):
        data = b'fixture source'
        manifest = {'files': [{'path': 'src/example.txt', 'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()}], 'total_bytes': len(data)}
        manifest['snapshot_sha256'] = worker.record_hash(manifest['files'])
        request = {'runtime_lock': json.loads((Path(__file__).parents[1] / 'runtime-lock.json').read_text()), 'run_id': 'run-' + '1' * 32, 'snapshot': {'manifest': manifest, 'files': [{'path': 'src/example.txt', 'data': base64.b64encode(data).decode()}]}}
        with patch.object(worker, 'doctor', return_value={'exit_code': 0}):
            worker.upload(request)
        return worker.run_path(request['run_id']), request

    def add_agent(self, path, purpose, number, record=None, decision='verified'):
        agent_id = 'agent-' + format(number, '032x')
        directory = path / 'control/agents' / agent_id
        directory.mkdir(parents=True)
        assignment = {'agent_id': agent_id, 'purpose': purpose, 'status': 'completed', 'fingerprints': []}
        if record:
            assignment.update(fingerprints=[record['fingerprint']], record_sha256=worker.record_hash(record), record_verdict=record['verdict'],
                verification={'fingerprint': record['fingerprint'], 'record_sha256': worker.record_hash(record), 'decision': decision,
                              'reviewed_paths': ['src/example.txt'], 'reason': 'fixture verification'})
        worker.atomic_json(directory / 'assignment.json', assignment)
        worker.tool_call(path, 'read_source', {'path': 'src/example.txt'}, role=agent_id)
        return agent_id

    def fixture_reports(self, path):
        for number in range(1, 5):
            self.add_agent(path, 'recon', number)
        for number in range(5, 7):
            self.add_agent(path, 'critic', number)
        manifest = json.loads(worker.read_regular(path, 'manifest.json'))
        metadata = {'run_status': 'complete', 'run_id': path.name, 'profile': 'standard', 'snapshot_sha256': manifest['snapshot_sha256']}
        ledger = [{'coverage_id': 'fixture-unit', 'status': 'covered', 'agent_id': 'agent-' + format(1, '032x'),
                   'starting_paths': ['src/example.txt'], 'reviewed_paths': ['src/example.txt'], 'result_fingerprints': []}]
        for name in worker.REPORTS:
            content = json.dumps(metadata) if name == 'run-metadata.json' else json.dumps(ledger) if name == 'coverage-ledger.json' else '[]' if name.endswith('.json') else '# Fixture report'
            worker.tool_call(path, 'write_report', {'name': name, 'content': content})
        return ledger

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
        result = worker.bounded_process([sys.executable, '-c', 'print("x"*100000); print("finished")'], limit=100, output_policy='tail')
        self.assertEqual(result['exit_code'], 0)
        self.assertIsNone(result['blocker'])
        self.assertTrue(result['output_truncated'])
        self.assertIn('finished', result['output'])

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
        self.assertFalse(any(arg.startswith(('--nofile=', '--fsize=')) for arg in args))
        self.assertGreater(args.index('--nproc=64'), args.index('/usr/bin/bwrap'))
        self.assertEqual(args[args.index('--nproc=64') - 1], '/usr/bin/prlimit')

    def test_coordinator_incomplete_reason_survives_worker_validation(self):
        path, _ = self.upload()
        metadata = {'run_status': 'incomplete', 'incomplete_reason': 'coverage gaps and missing dependency'}
        worker.atomic_json(path / 'reports' / 'run-metadata.json', metadata)
        result = {'exit_code': 0, 'output': '', 'blocker': None}
        validation = {'valid': False, 'errors': ['Skill run-metadata does not declare complete']}
        with patch.object(worker, 'doctor'), patch.object(worker, 'ensure_job_limits'), patch.object(worker, 'runtime_check'), patch.object(worker, 'bounded_process', return_value=result), patch.object(worker, 'validate_reports', return_value=validation):
            worker.audit_job(path)
        job = worker.state(path)
        self.assertEqual(job['status'], 'incomplete')
        self.assertEqual(job['reason_code'], 'audit_incomplete')
        self.assertIn('coverage gaps and missing dependency', job['reason'])
        saved = json.loads(worker.read_regular(path / 'reports', 'run-metadata.json'))
        self.assertEqual(saved['coordinator_incomplete_reason'], metadata['incomplete_reason'])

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
                self.fixture_reports(path)
                return {'exit_code': 0, 'output': '{"fixture":true}\n', 'blocker': None}
            validator_calls.append(command)
            return {'exit_code': 0, 'output': 'PASS: fixture', 'blocker': None}

        with patch.object(worker, 'doctor'), patch.object(worker, 'ensure_job_limits'), patch.object(worker, 'runtime_check'), patch.object(worker, 'bounded_process', side_effect=fake_process), patch.object(worker, 'skill_root', return_value=self.root):
            worker.audit_job(path)
        self.assertEqual(worker.state(path)['status'], 'completed')
        self.assertEqual(len(validator_calls), 2)
        self.assertTrue(worker.rpc({'action': 'fetch', 'run_id': path.name})['files'])
        self.assertTrue(json.loads(worker.read_regular(path, 'validation.json'))['valid'])

    def test_model_failure_becomes_incomplete_and_keeps_source_unchanged(self):
        path, _ = self.upload()
        with patch.object(worker, 'doctor'), patch.object(worker, 'ensure_job_limits'), patch.object(worker, 'runtime_check'), patch.object(worker, 'bounded_process', return_value={'exit_code': -9, 'output': 'fixture timeout', 'blocker': 'wall_clock_limit'}):
            worker.audit_job(path)
        self.assertEqual(worker.state(path)['status'], 'incomplete')
        self.assertIn('wall_clock_limit', worker.state(path)['reason'])
        worker.verify_source(path)

    def test_cancellation_finalizes_reports_after_process_cleanup(self):
        path, _ = self.upload()
        with patch.object(worker, 'doctor'), patch.object(worker, 'ensure_job_limits'), patch.object(worker, 'runtime_check'), patch.object(worker, 'bounded_process', side_effect=worker.UserCancelled()), patch.object(worker.signal, 'signal'):
            worker.audit_job(path)
        self.assertEqual(worker.state(path)['status'], 'cancelled')
        self.assertEqual(json.loads(worker.read_regular(path / 'reports', 'run-metadata.json'))['run_status'], 'incomplete')

    def test_model_policy_failure_is_surfaced_without_retry(self):
        path, _ = self.upload()
        message = 'This content was flagged for possible cybersecurity risk. Request access through your provider.'
        result = {'exit_code': 1, 'output': 'diagnostic warning\n' + json.dumps({'type': 'turn.failed', 'error': {'message': message}}), 'blocker': None}
        with patch.object(worker, 'doctor'), patch.object(worker, 'ensure_job_limits'), patch.object(worker, 'runtime_check'), patch.object(worker, 'bounded_process', return_value=result) as process:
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

    def test_revoked_authentication_in_plain_stderr_is_actionable(self):
        for output in ('auth error: 401, auth error code: token_revoked',
                       'Error: Daybreak account availability could not be determined: your refresh token was revoked.'):
            error = worker.model_failure({'exit_code': 1, 'output': output, 'blocker': None})
            self.assertEqual(error.code, 'codex_auth_revoked')
            self.assertIn('remote codex login', str(error))
            self.assertIn('resume', str(error))

    def test_daybreak_model_incompatibility_is_reported_without_switching_models(self):
        output = '{"type":"thread.started"}\nError: Daybreak is unavailable for model gpt-6.2-sol; turn it off or choose a compatible model\n'
        error = worker.model_failure({'exit_code': 1, 'output': output, 'blocker': None})
        self.assertEqual(error.code, 'daybreak_model_unavailable')
        self.assertIn('gpt-6.2-sol', str(error))
        self.assertIn('--model', str(error))

    def test_long_line_pages_reconstruct_every_character(self):
        text = '{"long":"' + 'αvalue' * 8000 + '"}\nlast line\n'
        args, received, pages = {}, '', 0
        while True:
            page = worker.text_page(text.encode(), args)
            received += page['text']
            pages += 1
            if not page['truncated']:
                break
            args = {'offset': page['next_offset'], 'column': page['next_column']}
        self.assertGreater(pages, 3)
        self.assertEqual(received, text)
        page = worker.text_page(('line\n' * 500).encode(), {'lines': 500})
        self.assertEqual(page['next_offset'], 200)
        self.assertTrue(page['truncated'])

    def test_start_failure_can_be_retried_and_queued_job_can_be_cancelled(self):
        path, _ = self.upload()
        bad = {'exit_code': 1, 'output': 'fixture failed to start', 'blocker': None}
        good = {'exit_code': 0, 'output': '', 'blocker': None}
        with patch.object(worker, 'doctor'), patch.object(worker, 'resource_probe'), patch.object(worker, 'bounded_process', side_effect=[bad, good]):
            with self.assertRaisesRegex(RuntimeError, 'retryable'):
                worker.rpc({'action': 'start', 'run_id': path.name})
        self.assertEqual(worker.state(path)['status'], 'uploaded')
        with patch.object(worker, 'doctor'), patch.object(worker, 'resource_probe'), patch.object(worker, 'bounded_process', return_value=good) as command:
            self.assertEqual(worker.rpc({'action': 'start', 'run_id': path.name})['status'], 'queued')
            self.assertIn('--property=MemoryMax=4294967296', command.call_args.args[0])
            result = worker.rpc({'action': 'cancel', 'run_id': path.name})
            self.assertEqual(result['status'], 'cancelled')
            self.assertTrue(worker.read_regular(path / 'reports', 'REPORT.md'))

    def test_dead_queued_service_recovers_as_incomplete(self):
        path, _ = self.upload()
        worker.update(path, status='queued', unit=worker.unit_name(path))
        with patch.object(worker, 'service_state', return_value={'ActiveState': 'failed', 'Result': 'oom-kill', 'ExecMainStatus': '9'}):
            result = worker.rpc({'action': 'status', 'run_id': path.name})
        self.assertEqual(result['status'], 'incomplete')
        self.assertIn('oom-kill', result['reason'])

    def test_parallel_start_requests_start_only_one_service(self):
        from concurrent.futures import ThreadPoolExecutor
        import threading
        path, _ = self.upload()
        barrier = threading.Barrier(2)
        good = {'exit_code': 0, 'output': '', 'blocker': None}
        with patch.object(worker, 'doctor', side_effect=lambda _: barrier.wait()), patch.object(worker, 'resource_probe'), patch.object(worker, 'bounded_process', return_value=good) as launch:
            with ThreadPoolExecutor(max_workers=2) as pool:
                futures = [pool.submit(worker.rpc, {'action': 'start', 'run_id': path.name}) for _ in range(2)]
                successes = 0
                for future in futures:
                    try:
                        future.result(timeout=5)
                        successes += 1
                    except ValueError:
                        pass
            self.assertEqual(successes, 1)
            self.assertEqual(launch.call_count, 1)

    def test_cgroup_limits_are_aggregate_and_fail_closed(self):
        good = {'memory.max': str(worker.JOB_MEMORY), 'memory.swap.max': '0', 'pids.max': str(worker.JOB_TASKS), 'cpu.max': '100000 100000'}
        worker.check_cgroup_values(good)
        for field, value in [('memory.max', 'max'), ('pids.max', 'max'), ('cpu.max', 'max 100000'), ('memory.swap.max', 'max')]:
            with self.assertRaises(RuntimeError):
                worker.check_cgroup_values({**good, field: value})

    def test_delegated_model_errors_are_not_hidden_as_exit_codes(self):
        path, _ = self.upload()
        message = 'This content was flagged for possible cybersecurity risk.'
        failed = {'exit_code': 1, 'output': json.dumps({'type': 'turn.failed', 'error': {'message': message}}), 'blocker': None}
        with patch.object(worker, 'bounded_process', return_value=failed):
            result = worker.tool_call(path, 'delegate', {'purpose': 'hunter', 'task': 'fixture task'})
        self.assertEqual(result['reason_code'], 'model_policy_block')
        self.assertIn(message, result['blocker'])
        self.assertEqual(worker.assignments(path)[result['agent_id']]['status'], 'failed')
        with self.assertRaises(worker.AuditFailure):
            worker.tool_call(path, 'delegate', {'purpose': 'hunter', 'task': 'retry forbidden'})
        with self.assertRaises(worker.AuditFailure):
            worker.tool_call(path, 'read_source', {'path': 'src/example.txt'})

    def test_record_verification_requires_real_independent_receipts(self):
        path, _ = self.upload()
        ledger = self.fixture_reports(path)
        record = {'fingerprint': 'fixture-boundary', 'verdict': 'confirmed',
                  'trace': [{'file': 'src/example.txt', 'line': 1}], 'evidence': [{'file': 'src/example.txt', 'line': 1}]}
        ledger[0]['result_fingerprints'] = [record['fingerprint']]
        worker.atomic_json(path / 'reports/coverage-ledger.json', ledger)
        worker.atomic_json(path / 'reports/findings.json', [record])
        self.assertTrue(any('verification' in error for error in worker.report_consistency(path)))
        self.add_agent(path, 'candidate_verifier', 10, record)
        self.add_agent(path, 'record_verifier', 11, record)
        self.assertEqual(worker.report_consistency(path), [])
        record['title'] = 'changed after verification'
        worker.atomic_json(path / 'reports/findings.json', [record])
        self.assertTrue(any('final record' in error for error in worker.report_consistency(path)))
        record['trace'][0]['file'] = 'not-uploaded.py'
        worker.atomic_json(path / 'reports/findings.json', [record])
        self.assertTrue(any('outside the snapshot' in error for error in worker.report_consistency(path)))

    def test_locked_skill_digest_detects_modification(self):
        root = self.root / 'skill'
        root.mkdir()
        (root / 'SKILL.md').write_text('fixture')
        original = worker.skill_digest(root)
        (root / 'SKILL.md').write_text('changed')
        self.assertNotEqual(original, worker.skill_digest(root))
        (root / 'link.md').symlink_to(root / 'SKILL.md')
        with self.assertRaisesRegex(ValueError, 'symlink'):
            worker.skill_digest(root)


if __name__ == '__main__':
    unittest.main()
