import { test } from 'node:test';
import assert from 'node:assert/strict';
import { formatProgress, resourceOptions, runOptions, timeoutSeconds } from '../src/pipeline.js';

test('run validation rejects invalid profiles, budgets and empty explicit model IDs', () => {
  assert.equal(runOptions({ model: 'gpt-6-sol' }).model, 'gpt-6-sol');
  for (const model of ['', ' gpt-6-sol', 'gpt-6-sol\n', 42, null]) assert.throws(() => runOptions({ model }), /model/);
  assert.throws(() => runOptions({ profile: 'unknown' }), /Profile/);
  assert.throws(() => runOptions({ timeout: '0' }), /timeout/);
  assert.equal(runOptions().timeout_seconds, 1800);
  assert.equal(runOptions({ timeout: '120' }).timeout_seconds, 7200);
  assert.equal(runOptions().agent_timeout_seconds, 1200);
  assert.equal(runOptions({ agentTimeout: '30' }).agent_timeout_seconds, 1800);
  assert.equal(timeoutSeconds('1'), 60);
  assert.equal(timeoutSeconds('240'), 14400);
  for (const value of ['0', '241', '7200', '1.5', 'bad']) {
    assert.throws(() => runOptions({ agentTimeout: value }), /agent-timeout/);
    assert.throws(() => runOptions({ timeout: value }), /timeout/);
    assert.throws(() => timeoutSeconds(value), /minutes/);
  }
});

test('run resources default to 4 GiB and four agents with validated overrides', () => {
  assert.deepEqual(resourceOptions(), { memory_mib: 4096, max_concurrent_agents: 4 });
  assert.deepEqual(resourceOptions({ memoryMib: '2048', maxConcurrentAgents: '2' }), { memory_mib: 2048, max_concurrent_agents: 2 });
  for (const value of ['0', '-1', '3.5', 'x', '65537']) assert.throws(() => resourceOptions({ memoryMib: value }));
  for (const value of ['0', '9', '1.5', 'x']) assert.throws(() => resourceOptions({ maxConcurrentAgents: value }));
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
  assert.match(formatProgress({ status: 'running', created_at: 100, coordinator_pass: 2, continuation: { pending_units: 6 } }, 120000), /coordinator pass 2; 6 coverage units queued for this pass/);
});
