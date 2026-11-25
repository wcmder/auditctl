import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { remoteExecution } from '../src/ssh.js';
import { run } from '../src/process.js';

test('sudo receives password only through stdin, preserving literal shell script', async () => {
  const password = 'dummy-$`-password';
  const script = `printf '%s' 'script with "double" and '\\''single'\n`;
  const execution = remoteExecution(script, { sudo: true, password });
  assert.ok(!execution.command.includes(password));
  assert.equal(execution.input, password + '\n');
  const directory = await mkdtemp(join(tmpdir(), 'auditctl-sudo-'));
  try {
    // A local fake sudo verifies transport without changing users or contacting a VM.
    await writeFile(join(directory, 'sudo'), `#!/usr/bin/env python3\nimport sys, subprocess\nassert sys.argv[1:6] == ['-S', '-k', '-p', '', '--']\nassert sys.stdin.readline() == 'dummy-$\u0060-password\\n'\nresult = subprocess.run(sys.argv[6:], stdin=sys.stdin)\nsys.exit(result.returncode)\n`, { mode: 0o700 });
    const output = await run('sh', ['-c', execution.command], { input: execution.input, env: { ...process.env, PATH: directory + ':' + process.env.PATH } });
    assert.equal(output, 'script with "double" and \'single');
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
test('ordinary commands and SSH-key provisioning do not receive sudo passwords', () => {
  assert.deepEqual(remoteExecution('id', { password: 'dummy' }), { command: 'sh -s', input: 'id' });
  assert.deepEqual(remoteExecution('id', { sudo: true }), { command: 'sh -s', input: 'id' });
  assert.throws(() => remoteExecution('id', { sudo: true, password: 'bad\ninput' }));
});
test('sudo child cannot read an unused authentication password', () => {
  const execution = remoteExecution('cat', { sudo: true, password: 'dummy' });
  assert.ok(execution.command.includes('exec </dev/null'));
});
