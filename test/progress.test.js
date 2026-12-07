import { test } from 'node:test';
import assert from 'node:assert/strict';
import { formatProgress, resourceOptions, runOptions, timeoutSeconds, waitForAuthentication } from '../src/pipeline.js';

test('authentication waiting requires a result and preserves failed/terminal states', async () => {
  const runId = 'run-' + '1'.repeat(32);
  let calls = 0, pauses = 0;
  const passed = { run_id: runId, status: 'running', auth_preflight: { status: 'passed' } };
  const actual = await waitForAuthentication({}, runId, 60, {
    request: async (_host, request) => {
      assert.equal(request.action, 'status'); assert.equal(request.run_id, runId);
      return ++calls === 1 ? { status: 'running', auth_preflight: { status: 'checking' } } : passed;
    }, pause: async () => { pauses++; }
  });
  assert.equal(actual, passed); assert.equal(calls, 2); assert.equal(pauses, 1);
  for (const job of [{ status: 'running', auth_preflight: { status: 'failed', reason_code: 'daybreak_auth_required' } },
                     { status: 'incomplete', reason: 'runtime unavailable' }, { status: 'cancelled' }]) {
    assert.equal(await waitForAuthentication({}, runId, 60, { request: async () => job }), job);
  }
  let time = 0;
  await assert.rejects(waitForAuthentication({}, runId, 60, {
    request: async () => ({ status: 'queued' }), now: () => time, pause: async () => { time += 200000; }
  }), /Stopped waiting for authentication/);
});

test('run validation rejects invalid profiles, budgets and empty explicit model IDs', () => {
  assert.equal(runOptions().model, 'gpt-6-sol');
  assert.equal(runOptions({ model: 'custom-model' }).model, 'custom-model');
  for (const model of ['', ' gpt-6-sol', 'gpt-6-sol\n', 42, null]) assert.throws(() => runOptions({ model }), /model/);
  assert.throws(() => runOptions({ profile: 'unknown' }), /Profile/);
  assert.throws(() => runOptions({ timeout: '0' }), /timeout/);
  assert.equal(runOptions().timeout_seconds, 10800);
  assert.equal(runOptions({ timeout: '120' }).timeout_seconds, 7200);
  assert.equal(runOptions().agent_timeout_seconds, 1200);
  assert.equal(runOptions({ agentTimeout: '30' }).agent_timeout_seconds, 1800);
  assert.equal(runOptions().sandbox_cpu_seconds, 120);
  assert.equal(runOptions().max_agents, 128);
  assert.equal(runOptions({ maxAgents: '256' }).max_agents, 256);
  for (const value of ['0', '7', '1025', '1.5', 'bad']) assert.throws(() => runOptions({ maxAgents: value }), /max-agents/);
  assert.equal(runOptions().sandbox_wall_seconds, 180);
  assert.equal(runOptions({ sandboxCpuSeconds: '240', sandboxWallSeconds: '300' }).sandbox_wall_seconds, 300);
  for (const value of ['0', '3601', '1.5', 'bad']) {
    assert.throws(() => runOptions({ sandboxCpuSeconds: value }), /sandbox-cpu-seconds/);
    assert.throws(() => runOptions({ sandboxWallSeconds: value }), /sandbox-wall-seconds/);
  }
  assert.equal(timeoutSeconds('1'), 60);
  assert.equal(timeoutSeconds('240'), 14400);
  for (const value of ['0', '241', '7200', '1.5', 'bad']) {
    assert.throws(() => runOptions({ agentTimeout: value }), /agent-timeout/);
    assert.throws(() => runOptions({ timeout: value }), /timeout/);
    assert.throws(() => timeoutSeconds(value), /minutes/);
  }
});

test('run resources default to 4 GiB and four agents with validated overrides', () => {
  assert.deepEqual(resourceOptions(), { memory_mib: 4096, max_concurrent_agents: 4, cpu_percent: 100 });
  assert.deepEqual(resourceOptions({ memoryMib: '2048', maxConcurrentAgents: '2', cpuPercent: '400' }), { memory_mib: 2048, max_concurrent_agents: 2, cpu_percent: 400 });
  for (const value of ['0', '-1', '3.5', 'x', '65537']) assert.throws(() => resourceOptions({ memoryMib: value }));
  for (const value of ['0', '9', '1.5', 'x']) assert.throws(() => resourceOptions({ maxConcurrentAgents: value }));
  for (const value of ['0', '-1', '6401', '1.5', 'x']) assert.throws(() => resourceOptions({ cpuPercent: value }), /cpu-percent/);
});

test('progress shows measured activity without implying completion', () => {
  const text = formatProgress({ status: 'running', started_at: 100, progress: {
    agents: { running: 1, completed: 8, failed: 0 }, running_purposes: ['critic'],
    source_files_read: 106, reports_written: 7, last_activity: { tool: 'read_source', at: 175 }
  } }, 190000);
  assert.match(text, /1m 30s elapsed/);
  assert.match(text, /1 running \(critic\), 8 completed, 0 failed/);
  assert.match(text, /106 source files read; 7\/7 reports written/);
  assert.match(text, /last tool: read_source 15s ago/);
  assert.match(formatProgress({ status: 'running', created_at: 100 }, 120000), /20s elapsed/);
  assert.match(formatProgress({ status: 'running', created_at: 100, auth_preflight: { status: 'checking' } }, 120000), /checking model authentication/);
  assert.match(formatProgress({ status: 'running', created_at: 100, coordinator_pass: 2, continuation: { pending_units: 6 } }, 120000), /coordinator pass 2; 6 coverage units queued for this pass/);
});


test('gateway runs require an explicit arbitrary model and preserve backend selection', () => {
  assert.equal(runOptions().backend, 'codex');
  assert.throws(() => runOptions({ backend: 'unknown' }), /backend/);
  assert.throws(() => runOptions({ backend: 'gateway' }), /model/);
  const options = runOptions({ backend: 'gateway', model: 'future-private-model-withtools' });
  assert.equal(options.backend, 'gateway');
  assert.equal(options.model, 'future-private-model-withtools');
});


test('named gateways imply gateway backend and reject conflicting or unsafe names', () => {
  const options = runOptions({ backendGw: 'private-net', model: 'any-model' });
  assert.equal(options.backend, 'gateway');
  assert.equal(options.gateway_name, 'private-net');
  assert.throws(() => runOptions({ backend: 'codex', backendGw: 'private-net' }), /backend/);
  for (const name of ['', '../private', 'a/b', 'has space', 'x'.repeat(65)]) {
    assert.throws(() => runOptions({ backendGw: name, model: 'any-model' }), /gateway name/);
  }
});
