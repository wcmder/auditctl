import { test } from 'node:test';
import assert from 'node:assert/strict';
import { access, readdir, readFile, stat } from 'node:fs/promises';
import { dirname } from 'node:path';
import { run } from '../src/process.js';
import { withPassword, validatePassword, promptPassword } from '../src/password.js';
import { PassThrough } from 'node:stream';

test('askpass delivers password once without putting it in files or environment and cleans up', async () => {
  const dummy = 'fixture-secret-$`quotes';
  let directory;
  await withPassword(dummy, async env => {
    directory = dirname(env.SSH_ASKPASS);
    assert.ok(!Object.values(env).includes(dummy));
    assert.equal((await stat(directory)).mode & 0o777, 0o700);
    assert.equal((await stat(env.AUDITCTL_PASSWORD_SOCKET)).mode & 0o777, 0o600);
    assert.equal((await readdir(directory)).length, 2);
    assert.ok(!(await readFile(env.SSH_ASKPASS, 'utf8')).includes(dummy));
    const noninteractive = { ...env, AUDITCTL_INTERACTIVE: '0' };
    await assert.rejects(run(env.SSH_ASKPASS, ['Are you sure you want to continue connecting (yes/no/[fingerprint])? '], { env: noninteractive }));
    await assert.rejects(run(env.SSH_ASKPASS, ['Unexpected prompt'], { env }));
    assert.equal(await run(env.SSH_ASKPASS, ["fixture@vm's password: "], { env }), dummy);
    assert.equal(await run(env.SSH_ASKPASS, ["fixture@vm's password: "], { env }), '');
  });
  await assert.rejects(access(directory));
});
test('askpass cleans up on connection failure', async () => {
  let path;
  await assert.rejects(withPassword('fixture', async env => {
    path = env.SSH_ASKPASS;
    throw new Error('connection failed');
  }), /connection failed/);
  await assert.rejects(access(path));
});
test('rejects invalid passwords and nonterminal entry', async () => {
  for (const secret of ['', 'a\nb', 'a\rb', 'a\0b']) assert.throws(() => validatePassword(secret));
  assert.throws(() => promptPassword({ isTTY: false }), /interactive terminal/);
});
test('password input does not echo and restores terminal state', async () => {
  const input = new PassThrough();
  input.isTTY = true;
  input.isRaw = false;
  input.setRawMode = value => { input.isRaw = value; };
  const output = new PassThrough();
  let displayed = '';
  output.on('data', value => { displayed += value; });
  const pending = promptPassword(input, output);
  input.write('fixture\u007fX\r');
  assert.equal(await pending, 'fixturX');
  assert.equal(input.isRaw, false);
  assert.ok(!displayed.includes('fixtur'));
});

test('password input preserves UTF-8 characters split between terminal reads', async () => {
  const input = new PassThrough(); input.isTTY = true; input.setRawMode = () => {};
  const output = new PassThrough();
  const pending = promptPassword(input, output);
  const bytes = Buffer.from('fixture-🔑');
  input.write(bytes.subarray(0, bytes.length - 2));
  input.write(bytes.subarray(bytes.length - 2));
  input.write('\r');
  assert.equal(await pending, 'fixture-🔑');
});
