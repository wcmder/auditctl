import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { controlPayload } from '../src/control-payload.js';

test('control payload is syntax checked once and survives later file edits', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'auditctl-payload-'));
  try {
    const source = join(directory, 'worker.py');
    await writeFile(source, 'value = 1\n');
    const load = controlPayload(source);
    const original = await load();
    await writeFile(source, 'invalid python syntax!');
    assert.equal(await load(), original);
    await assert.rejects(controlPayload(source)(), /SyntaxError/);
    await writeFile(source, 'value = 2\n');
    assert.notEqual(await controlPayload(source)(), original);
  } finally { await rm(directory, { recursive: true, force: true }); }
});
