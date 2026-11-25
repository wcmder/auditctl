import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { normalizePublicKey, provisionScript, prepareWorkerScript } from '../src/provision.js';
import { bootstrapScript, codexLoginScript } from '../src/bootstrap.js';

const type = Buffer.from('ssh-ed25519');
const key = Buffer.concat([Buffer.from([0, 0, 0, 11]), type, Buffer.from([0, 0, 0, 32]), Buffer.alloc(32, 7)]);
const publicKey = `ssh-ed25519 ${key.toString('base64')}`;

test('normalizes public key and strips comments and shell input', () => {
  assert.equal(normalizePublicKey(`${publicKey} comment; $(bad)`), publicKey);
  for (const invalid of ['ssh-ed25519 bad', 'ssh-rsa AAAA', 'command="bad" ' + publicKey, '']) assert.throws(() => normalizePublicKey(invalid));
});
test('provision and bootstrap scripts parse as POSIX shell', () => {
  for (const script of [provisionScript(publicKey), prepareWorkerScript, bootstrapScript, codexLoginScript]) {
    const result = spawnSync('sh', ['-n'], { input: script, encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
  }
});
test('provisioning uses noninteractive sudo and does not grant auditor sudo', () => {
  const script = provisionScript(publicKey);
  assert.ok(script.includes('set -- sudo -n sh -s'));
  assert.ok(script.includes('sha256sum --check --strict'));
  assert.ok(script.includes('os.O_NOFOLLOW'));
  assert.ok(!script.includes('NOPASSWD'));
  assert.ok(!script.includes('usermod -aG'));
});
