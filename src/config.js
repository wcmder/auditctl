import { readFile } from 'node:fs/promises';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';

export const defaultHostsFile = () => join(process.cwd(), 'hosts.json');
export const resolveHostsFile = (file = defaultHostsFile()) => resolve(file.startsWith('~/') ? join(homedir(), file.slice(2)) : file);

export function validateHost(name, config) {
  if (!/^[a-zA-Z0-9_-]+$/.test(name)) throw new Error('Invalid host alias');
  const host = config?.hosts?.[name];
  if (!host) throw new Error(`Unknown host: ${name}`);
  if (typeof host.hostname !== 'string' || !/^[a-zA-Z0-9][a-zA-Z0-9.:-]*$/.test(host.hostname)) throw new Error('Invalid hostname');
  if (typeof host.username !== 'string' || !/^[a-zA-Z_][a-zA-Z0-9_-]*$/.test(host.username)) throw new Error('Invalid username');
  const port = host.port ?? 22;
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('Invalid SSH port');
  if ('auth' in host) throw new Error('Replace the auth object with auth_type and keyring_service');
  if ('credentialRef' in host) throw new Error('Remove credentialRef; use keyring_service and username');
  if (!['ssh-key', 'password'].includes(host.auth_type)) throw new Error('Expected auth_type to be ssh-key or password');
  if ('keyring_username' in host) throw new Error('Remove keyring_username; the Keychain account always uses username');
  const service = host.keyring_service;
  if (typeof service !== 'string' || !service.trim() || service.length > 200 || /[\x00-\x1f\x7f]/.test(service)) throw new Error('Invalid keyring_service');
  return { ...host, port };
}

export async function loadHost(name, file = defaultHostsFile()) {
  return validateHost(name, JSON.parse(await readFile(resolveHostsFile(file), 'utf8')));
}
