import { test } from 'node:test';
import assert from 'node:assert/strict';
import { validateHost, defaultHostsFile, resolveHostsFile, loadHost } from '../src/config.js';
import { homedir } from 'node:os';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { sshArgs } from '../src/ssh.js';
import { validatePrivateKey } from '../src/private-key.js';
import { generateKeyPairSync } from 'node:crypto';
import { keyringRequest } from '../src/keyring.js';

const host = { hostname: '203.0.113.10', username: 'auditor', keyring_service: 'auditctl', auth_type: 'ssh-key' };
test('defaults to hosts.json in the current working directory', () => {
  assert.equal(defaultHostsFile(), join(process.cwd(), 'hosts.json'));
});
test('host file expansion is shared by configuration loading and snapshot exclusions', () => {
  assert.equal(resolveHostsFile('~/audit-hosts.json'), join(homedir(), 'audit-hosts.json'));
  assert.throws(() => validateHost('vm', { hosts: { vm: { ...host, credentialRef: 'legacy' } } }), /credentialRef/);
});
test('explicit hosts-file overrides the default configuration', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'auditctl-config-'));
  try {
    const file = join(directory, 'custom.json');
    await writeFile(file, JSON.stringify({ hosts: { fixture: host } }));
    assert.equal((await loadHost('fixture', file)).username, 'auditor');
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
test('host mapping defaults port without a separate keyring username', () => {
  assert.equal(validateHost('audit-vm', { hosts: { 'audit-vm': host } }).port, 22);
  const resolved = validateHost('vm', { hosts: { vm: { ...host, auth_type: 'password' } } });
  assert.equal(resolved.auth_type, 'password');
  assert.equal(keyringRequest('get', resolved).account, resolved.username);
  assert.ok(!('keyring_username' in resolved));
});
test('keyring service and account match the existing projects convention', () => {
  const resolved = validateHost('vm', { hosts: { vm: { ...host, keyring_service: 'existing-service' } } });
  assert.deepEqual(keyringRequest('get', resolved), { action: 'get', service: 'existing-service', account: 'auditor', secret: undefined });
  assert.equal(keyringRequest('get', host).account, 'auditor');
});
test('all credential operations use the SSH username even with an unvalidated override', () => {
  for (const action of ['get', 'set', 'delete']) {
    assert.equal(keyringRequest(action, { ...host, keyring_username: 'other' }).account, 'auditor');
  }
  for (const username of ['auditor', 'other', '']) {
    assert.throws(() => validateHost('vm', { hosts: { vm: { ...host, keyring_username: username } } }), /Remove keyring_username/);
  }
});
test('rejects missing service, invalid account and obsolete auth object', () => {
  for (const patch of [{ keyring_service: undefined }, { keyring_service: '' }, { keyring_username: '' }, { keyring_service: 'x\ny' }, { auth: { type: 'password', credentialRef: 'legacy' } }]) {
    assert.throws(() => validateHost('vm', { hosts: { vm: { ...host, ...patch } } }));
  }
});
test('password authentication disables key and interactive fallback', () => {
  const args = sshArgs({ ...host, port: 22, auth_type: 'password' });
  for (const option of ['StrictHostKeyChecking=yes', 'PreferredAuthentications=password', 'PubkeyAuthentication=no', 'NumberOfPasswordPrompts=1', 'KbdInteractiveAuthentication=no']) assert.ok(args.includes(option));
});
test('rejects invalid aliases, SSH options, shell input, ports and credentials', () => {
  for (const patch of [{ hostname: '-oProxyCommand=evil' }, { hostname: 'host;evil' }, { username: 'a\nb' }, { port: 0 }, { port: '22' }, { auth_type: 'invalid' }, { auth_type: undefined }]) {
    assert.throws(() => validateHost('vm', { hosts: { vm: { ...host, ...patch } } }));
  }
  assert.throws(() => validateHost('unknown', { hosts: {} }));
  assert.throws(() => validateHost('../vm', {}));
});
test('SSH enforces host verification and disables forwarding and ambient identities', () => {
  const args = sshArgs({ ...host, port: 22 });
  for (const option of ['StrictHostKeyChecking=yes', 'BatchMode=yes', 'ForwardAgent=no', 'ClearAllForwardings=yes', 'IdentityFile=none']) assert.ok(args.includes(option));
  assert.deepEqual(args.slice(0, 2), ['-F', '/dev/null']);
});
test('accepts a real private key and rejects malformed and encrypted PEM', () => {
  const { privateKey } = generateKeyPairSync('ed25519');
  validatePrivateKey(privateKey.export({ type: 'pkcs8', format: 'pem' }));
  assert.throws(() => validatePrivateKey('not a key'));
  assert.throws(() => validatePrivateKey(privateKey.export({ type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase: 'test-only' })));
});
test('rejects encrypted OpenSSH keys before storing credentials', () => {
  const cipher = Buffer.from('aes256-ctr');
  const size = Buffer.alloc(4); size.writeUInt32BE(cipher.length);
  const body = Buffer.concat([Buffer.from('openssh-key-v1\0'), size, cipher]).toString('base64');
  assert.throws(() => validatePrivateKey(`-----BEGIN OPENSSH PRIVATE KEY-----\n${body}\n-----END OPENSSH PRIVATE KEY-----`), /Encrypted keys/);
});
