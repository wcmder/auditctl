import { createPrivateKey } from 'node:crypto';

export function validatePrivateKey(secret) {
  if (secret.includes('-----BEGIN OPENSSH PRIVATE KEY-----')) {
    const body = secret.match(/-----BEGIN OPENSSH PRIVATE KEY-----\s+([A-Za-z0-9+/=\s]+)-----END OPENSSH PRIVATE KEY-----/);
    if (!body) throw new Error('Invalid OpenSSH private key');
    const data = Buffer.from(body[1].replace(/\s/g, ''), 'base64');
    const magic = Buffer.from('openssh-key-v1\0');
    if (!data.subarray(0, magic.length).equals(magic) || data.length < magic.length + 4) throw new Error('Invalid OpenSSH private key');
    const length = data.readUInt32BE(magic.length);
    if (length > data.length - magic.length - 4) throw new Error('Invalid OpenSSH private key');
    const cipher = data.subarray(magic.length + 4, magic.length + 4 + length).toString();
    if (cipher !== 'none') throw new Error('Encrypted keys are not yet supported; use a dedicated unencrypted audit key');
  } else {
    createPrivateKey(secret);
  }
}
