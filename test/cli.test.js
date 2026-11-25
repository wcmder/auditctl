import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, symlink, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { run } from '../src/process.js';

const cli = fileURLToPath(new URL('../src/cli.js', import.meta.url));
test('linked command works and run dry-run needs neither host nor credentials', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'auditctl-cli-'));
  try {
    const entry = join(directory, 'auditctl');
    await symlink(cli, entry);
    assert.match(await run(process.execPath, [entry, '--help']), /auditctl preview/);
    const { mkdir } = await import('node:fs/promises');
    const source = join(directory, 'source');
    await mkdir(source);
    await writeFile(join(source, 'fixture.txt'), 'fixture');
    assert.match(await run(process.execPath, [entry, 'run', source, '--dry-run']), /no VM connection or model request/);
    await assert.rejects(run(process.execPath, [entry, 'cancel', 'run-' + '1'.repeat(32), '--dry-run']), /not cancel/);
  } finally { await rm(directory, { recursive: true, force: true }); }
});
