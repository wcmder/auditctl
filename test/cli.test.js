import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, symlink, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { run } from '../src/process.js';

const cli = fileURLToPath(new URL('../src/cli.js', import.meta.url));
test('preview excludes a selected host file expressed with a quoted home prefix', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'auditctl-home-config-'));
  try {
    await writeFile(join(directory, 'private-hosts.json'), '{"hosts":{}}');
    await writeFile(join(directory, 'source.txt'), 'fixture');
    const result = JSON.parse(await run(process.execPath, [cli, 'preview', directory, '--hosts-file', '~/private-hosts.json', '--json'],
      { env: { ...process.env, HOME: directory } }));
    assert.deepEqual(result.files.map(file => file.path), ['source.txt']);
  } finally { await rm(directory, { recursive: true, force: true }); }
});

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
    await mkdir(join(source, 'nested/cache'), { recursive: true });
    await mkdir(join(source, 'build'));
    await writeFile(join(source, 'nested/cache/skip.txt'), 'excluded');
    await writeFile(join(source, 'build/skip.txt'), 'excluded');
    for (const action of ['preview', 'run']) {
      const result = JSON.parse(await run(process.execPath, [entry, action, source, '--dry-run', '--json', '--exclude-dir', 'cache', '--exclude-dir', 'build']));
      assert.deepEqual(result.files.map(file => file.path), ['fixture.txt']);
      assert.deepEqual(result.exclude_dirs, ['build', 'cache']);
    }
    await assert.rejects(run(process.execPath, [entry, 'preview', source, '--exclude-dir', '../cache']), /directory name/);
    for (const action of ['preview', 'run']) {
      await assert.rejects(run(process.execPath, [entry, action, source, '--dry-run', '--exclude-dir', 'typo']), /not found in workspace.*typo/);
    }
    await assert.rejects(run(process.execPath, [entry, 'status', 'run-' + '1'.repeat(32), '--exclude-dir', 'cache']), /only for preview and run/);
    for (const args of [['--profile', 'invalid'], ['--timeout', '0'], ['--agent-timeout', '0'], ['--cpu-percent', '0'], ['--model', '']]) {
      await assert.rejects(run(process.execPath, [entry, 'run', source, '--dry-run', ...args]));
    }
    assert.match(await run(process.execPath, [entry, 'run', source, '--dry-run']), /no VM connection or model request/);
    const converted = await run(process.execPath, [entry, 'run', source, '--dry-run', '--timeout', '120', '--agent-timeout', '30', '--cpu-percent', '400', '--sandbox-cpu-seconds', '240', '--sandbox-wall-seconds', '300', '--max-agents', '256']);
    assert.match(converted, /"agent_timeout_seconds":1800/);
    assert.match(converted, /"timeout_seconds":7200/);
    assert.match(converted, /"cpu_percent":400/);
    assert.match(converted, /"sandbox_cpu_seconds":240/);
    assert.match(converted, /"sandbox_wall_seconds":300/);
    assert.match(converted, /"max_agents":256/);
    await assert.rejects(run(process.execPath, [entry, 'cancel', 'run-' + '1'.repeat(32), '--dry-run']), /not cancel/);
  } finally { await rm(directory, { recursive: true, force: true }); }
});
