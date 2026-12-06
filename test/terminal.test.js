import { test } from 'node:test';
import assert from 'node:assert/strict';
import { safeTerminal, blueRunSummary } from '../src/terminal.js';
import { formatAuditOutcome } from '../src/pipeline.js';
test('terminal display escapes source controls while retaining text and trusted status colors', () => {
  const raw = 'source\u202e\x1b[2J\rspoof\n\t正常';
  assert.equal(safeTerminal(raw), 'source\\u202e\\u001b[2J\\u000dspoof\n\t正常');
  const outcome = formatAuditOutcome({ status: 'incomplete', reason: raw }, true);
  assert.ok(outcome.startsWith('\x1b[31m'));
  assert.ok(outcome.endsWith('\x1b[0m'));
  assert.ok(outcome.includes('\\u202e'));
  assert.equal((outcome.match(/\x1b/g) || []).length, 2);
  assert.equal(blueRunSummary(raw, true), `\x1b[34m${safeTerminal(raw)}\x1b[0m`);
  assert.equal(blueRunSummary(raw, false), safeTerminal(raw));
});
