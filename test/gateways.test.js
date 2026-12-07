import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, writeFile, mkdir, symlink, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { saveGateway, listGateways, loadGateway, gatewayForJob, validateGateway, validateGatewayToken } from '../src/gateways.js';

test('gateway config stays local and token goes only to the secret store', async () => {
  const root = await mkdtemp(join(tmpdir(), 'auditctl-gateways-'));
  const secrets = new Map();
  const secretStore = async (action, account, token) => {
    assert.equal(account.keyring_service, 'auditctl.gateway');
    if (action === 'set') secrets.set(account.username, token);
    return secrets.get(account.username);
  };
  try {
    const options = { root, secretStore };
    await saveGateway('office', { base_url: 'https://office.example/v1', token: 'must-not-be-saved' }, 'private-token', options);
    const raw = await readFile(join(root, 'office.json'), 'utf8');
    assert.doesNotMatch(raw, /token/);
    const credential = await loadGateway('office', options);
    assert.equal(credential.token, 'private-token');
    assert.equal(credential.name, 'office');
    assert.deepEqual(await gatewayForJob({ backend: 'codex' }, options), {});
    assert.deepEqual(await gatewayForJob({ backend: 'gateway', gateway_name: 'office' }, options), { gateway_credential: credential });
    await assert.rejects(loadGateway('missing', options));
    await assert.rejects(loadGateway('../office', options), /name/);
  } finally { await rm(root, { recursive: true, force: true }); }
});

test('gateway URL and token validation rejects unsafe values', () => {
  for (const url of ['http://example/v1', 'https://user:password@example', 'https://example?token=secret']) assert.throws(() => validateGateway({ base_url: url }));
  for (const token of ['', 'bad\nheader', 'x'.repeat(16385)]) assert.throws(() => validateGatewayToken(token));
});


test('gateway listing shows safe configuration fields without reading credentials', async () => {
  const root = await mkdtemp(join(tmpdir(), 'auditctl-gateway-list-'));
  try {
    assert.deepEqual(await listGateways({ root: join(root, 'missing') }), []);
    await writeFile(join(root, 'office.json'), JSON.stringify({ base_url: 'https://office.example/v1', token: 'never-print-this' }));
    await writeFile(join(root, 'genai.json'), JSON.stringify({ base_url: 'https://genai.example/v1', ca_pem: 'private-ca-content' }));
    await writeFile(join(root, 'broken.json'), '{broken never-print-this');
    await writeFile(join(root, 'not a gateway.json'), '{}');
    await symlink(join(root, 'office.json'), join(root, 'linked.json'));
    const entries = await listGateways({ root });
    assert.deepEqual(entries, [
      { name: 'broken', error: 'Invalid gateway configuration' },
      { name: 'genai', base_url: 'https://genai.example/v1', custom_ca: true },
      { name: 'office', base_url: 'https://office.example/v1', custom_ca: false }
    ]);
    assert.doesNotMatch(JSON.stringify(entries), /never-print-this|private-ca-content/);
  } finally { await rm(root, { recursive: true, force: true }); }
});

test('gateway list CLI works without SSH or Keychain and supports JSON', async () => {
  const { run } = await import('../src/process.js');
  const { fileURLToPath } = await import('node:url');
  const cli = fileURLToPath(new URL('../src/cli.js', import.meta.url));
  const home = await mkdtemp(join(tmpdir(), 'auditctl-gateway-home-'));
  const env = { ...process.env, HOME: home };
  try {
    assert.match(await run(process.execPath, [cli, 'gateway', 'list'], { env }), /No gateways configured/);
    const root = join(home, '.config/auditctl/gateways');
    await mkdir(root, { recursive: true });
    await writeFile(join(root, 'genai.json'), JSON.stringify({ base_url: 'https://genai.example/v1' }));
    assert.match(await run(process.execPath, [cli, 'gateway', 'list'], { env }), /genai\thttps:\/\/genai.example\/v1\tsystem/);
    assert.deepEqual(JSON.parse(await run(process.execPath, [cli, 'gateway', 'list', '--json'], { env })),
      [{ name: 'genai', base_url: 'https://genai.example/v1', custom_ca: false }]);
    await assert.rejects(run(process.execPath, [cli, 'gateway', 'list', 'extra'], { env }), /Use gateway list/);
  } finally { await rm(home, { recursive: true, force: true }); }
});
