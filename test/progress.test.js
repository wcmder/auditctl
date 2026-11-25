import { test } from 'node:test';
import assert from 'node:assert/strict';
import { formatProgress } from '../src/pipeline.js';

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
});
