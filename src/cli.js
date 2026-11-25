#!/usr/bin/env node
import { readFile } from 'node:fs/promises';
import { parseArgs } from 'node:util';
import { loadHost } from './config.js';
import { keyring } from './keyring.js';
import { withSSH } from './ssh.js';
import { bootstrapScript, codexLoginScript } from './bootstrap.js';
import { validatePrivateKey } from './private-key.js';
import { pathToFileURL } from 'node:url';
import { realpathSync } from 'node:fs';
import { provisionScript } from './provision.js';
import { promptPassword } from './password.js';

const help = `auditctl — remote security audit setup

  auditctl credentials set --host NAME [--key-file PATH]
  auditctl credentials delete --host NAME
  auditctl remote check --host NAME
  auditctl remote provision --host ADMIN --public-key-file PATH [--dry-run]
  auditctl remote bootstrap --host NAME [--dry-run]
  auditctl remote codex login --host NAME

Options: --hosts-file PATH (default: ./hosts.json), --help
SSH-key hosts support unencrypted private keys in this release.
Password hosts prompt securely when setting credentials.
Key files are read locally and stored in macOS Keychain; no secret arguments.
Bootstrap installs Codex and the skill; it does not run an audit.
`;

export async function main(args = process.argv.slice(2)) {
  const { values, positionals } = parseArgs({ args, allowPositionals: true, options: {
    host: { type: 'string' }, 'hosts-file': { type: 'string' },
    'key-file': { type: 'string' }, 'public-key-file': { type: 'string' }, 'dry-run': { type: 'boolean' }, help: { type: 'boolean' }
  } });
  if (values.help || positionals.length === 0) { console.log(help); return; }
  const command = positionals.join(' ');
  if (!['credentials set', 'credentials delete', 'remote check', 'remote provision', 'remote bootstrap', 'remote codex login'].includes(command)) throw new Error('Unknown command. Use --help');
  if (!values.host) throw new Error('--host is required');
  const host = await loadHost(values.host, values['hosts-file']);
  if (command === 'credentials set') {
    if (host.auth_type === 'password' && values['key-file']) throw new Error('--key-file does not apply to password hosts');
    if (host.auth_type === 'ssh-key' && !values['key-file']) throw new Error('--key-file is required');
    const secret = host.auth_type === 'password' ? await promptPassword() : await readFile(values['key-file'], 'utf8');
    if (host.auth_type === 'ssh-key') validatePrivateKey(secret);
    await keyring('set', host, secret);
    console.log(`Credential saved for ${values.host}`);
  } else if (command === 'credentials delete') {
    await keyring('delete', host);
    console.log(`Credential deleted for ${values.host}`);
  } else if (command === 'remote provision') {
    if (!values['public-key-file']) throw new Error('--public-key-file is required');
    const script = provisionScript(await readFile(values['public-key-file'], 'utf8'));
    if (values['dry-run']) console.log(script);
    else await withSSH(host, execute => execute(script, { sudo: true }));
  } else if (['remote bootstrap', 'remote codex login'].includes(command) && values['dry-run']) {
    console.log(command === 'remote bootstrap' ? bootstrapScript : codexLoginScript);
  } else {
    const script = command === 'remote codex login' ? codexLoginScript : command === 'remote check' ? 'set -eu\nuname -s\nid -un\n' : bootstrapScript;
    await withSSH(host, execute => execute(script));
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href) {
  main().catch(error => { console.error(`auditctl: ${error.message}`); process.exitCode = 1; });
}
