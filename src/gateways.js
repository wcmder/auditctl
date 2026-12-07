import { readFile, readdir, mkdir, writeFile } from 'node:fs/promises';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { keyring } from './keyring.js';

export function gatewayName(name = 'default') {
  if (typeof name !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/.test(name)) throw new Error('Invalid gateway name');
  return name;
}
export function validateGateway(config) {
  if (typeof config.base_url !== 'string' || config.base_url.length > 4096) throw new Error('Invalid gateway URL');
  const url = new URL(config.base_url);
  if (url.protocol !== 'https:' || !url.hostname || url.username || url.password || url.search || url.hash) throw new Error('Gateway URL must use HTTPS without credentials, query or fragment');
  if (config.ca_pem !== undefined && (typeof config.ca_pem !== 'string' || config.ca_pem.length > 32768)) throw new Error('Gateway CA certificate is too large');
  return { base_url: url.href.replace(/\/+$/, ''), ...(config.ca_pem !== undefined ? { ca_pem: config.ca_pem } : {}) };
}
export function validateGatewayToken(token) {
  if (typeof token !== 'string' || !/^[\x21-\x7e]{1,16384}$/.test(token)) throw new Error('Invalid gateway token');
  return token;
}
const account = name => ({ keyring_service: 'auditctl.gateway', username: gatewayName(name) });
const directory = () => join(homedir(), '.config', 'auditctl', 'gateways');
export async function saveGateway(name, config, token, { secretStore = keyring, root = directory() } = {}) {
  name = gatewayName(name);
  config = validateGateway(config);
  validateGatewayToken(token);
  await mkdir(root, { recursive: true, mode: 0o700 });
  await secretStore('set', account(name), token);
  await writeFile(join(root, `${name}.json`), JSON.stringify(config, null, 2) + '\n', { mode: 0o600 });
}
export async function loadGateway(name = 'default', { secretStore = keyring, root = directory() } = {}) {
  name = gatewayName(name);
  const config = validateGateway(JSON.parse(await readFile(join(root, `${name}.json`), 'utf8')));
  const token = validateGatewayToken(await secretStore('get', account(name)));
  return { name, ...config, token };
}
export async function gatewayForJob(job, options) {
  return job.backend === 'gateway' ? { gateway_credential: await loadGateway(job.gateway_name ?? 'default', options) } : {};
}

export async function listGateways({ root = directory() } = {}) {
  let entries;
  try { entries = await readdir(root, { withFileTypes: true }); }
  catch (error) { if (error.code === 'ENOENT') return []; throw error; }
  const names = entries.filter(entry => entry.isFile() && /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}\.json$/.test(entry.name))
    .map(entry => entry.name.slice(0, -5)).sort();
  return Promise.all(names.map(async name => {
    try {
      const config = validateGateway(JSON.parse(await readFile(join(root, `${name}.json`), 'utf8')));
      return { name, base_url: config.base_url, custom_ca: Boolean(config.ca_pem) };
    } catch { return { name, error: 'Invalid gateway configuration' }; }
  }));
}
