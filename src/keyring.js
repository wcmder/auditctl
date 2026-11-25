import { fileURLToPath } from 'node:url';
import { run } from './process.js';

export function keyringRequest(action, host, secret) {
  return { action, service: host.keyring_service, account: host.username, secret };
}

export async function keyring(action, host, secret) {
  if (process.platform !== 'darwin') throw new Error('This release supports macOS Keychain only');
  return run('/usr/bin/swift', [fileURLToPath(new URL('../helpers/keychain.swift', import.meta.url))], {
    input: JSON.stringify(keyringRequest(action, host, secret))
  });
}
