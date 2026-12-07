#!/usr/bin/env node
import { print, safeTerminal } from './terminal.js';
import { readFile } from 'node:fs/promises';
import { parseArgs } from 'node:util';
import { loadHost } from './config.js';
import { saveGateway, listGateways, validateGateway, gatewayName } from './gateways.js';
import { keyring } from './keyring.js';
import { withSSH } from './ssh.js';
import { bootstrapScript, codexLoginScript } from './bootstrap.js';
import { validatePrivateKey } from './private-key.js';
import { pathToFileURL } from 'node:url';
import { realpathSync } from 'node:fs';
import { provisionScript, prepareWorkerScript } from './provision.js';
import { promptPassword } from './password.js';
import { snapshotWorkspace, runAudit, resumeAudit, remoteRequest, startAudit, fetchRun, validRunId, runOptions } from './pipeline.js';

const help = `auditctl — remote security audit setup

  auditctl gateway list [--json]
  auditctl gateway set NAME --url HTTPS_URL [--ca-file PATH]
  auditctl credentials set --host NAME [--key-file PATH]
  auditctl credentials delete --host NAME
  auditctl remote check --host NAME
  auditctl remote doctor --host NAME
  auditctl remote provision --host ADMIN --public-key-file PATH [--dry-run]
  auditctl remote prepare-worker --host ADMIN [--dry-run]
  auditctl remote bootstrap --host NAME [--dry-run]
  auditctl remote codex login --host NAME
  auditctl preview WORKSPACE [--details | --json]
  auditctl run WORKSPACE --host NAME [--profile standard] [--detach] [--dry-run]
  auditctl status RUN_ID --host NAME
  auditctl start RUN_ID --host NAME
  auditctl resume RUN_ID --host NAME [--timeout MINUTES] [--detach] [--policy-access-resolved]
  auditctl logs RUN_ID --host NAME
  auditctl fetch RUN_ID --host NAME [--output PATH]
  auditctl cancel RUN_ID --host NAME

Options: --backend codex|gateway (default: codex), --backend-gw NAME (select a named gateway), --hosts-file PATH (default: ./hosts.json), --model MODEL (Codex default: gpt-6-sol; required for gateway),
         --timeout MINUTES (default: 180, range: 1–240),
         --agent-timeout MINUTES (default: 20, range: 1–240),
         --exclude-dir NAME (repeatable; exclude matching directory names at any depth),
         --max-workspace-mib N (default: 64, maximum: 128),
         --memory-mib N (default: 4096), --max-concurrent-agents N (default: 4),
         --cpu-percent N (default: 100; 100 = one CPU; range: 1–6400),
         --sandbox-cpu-seconds N (default: 120; per process; range: 1–3600),
         --sandbox-wall-seconds N (default: 180; per check; range: 1–3600),
         --max-agents N (default: 128; total assignments across attempts; range: 8–1024),
         --profile quick|standard|deep, --output PATH, --details, --json, --help
SSH-key hosts support unencrypted private keys in this release.
Password hosts prompt securely when setting credentials.
Key files are read locally and stored in macOS Keychain; no secret arguments.
Bootstrap installs Codex and the skill; it does not run an audit.
`;

export async function main(args = process.argv.slice(2)) {
  const { values, positionals } = parseArgs({ args, allowPositionals: true, options: {
    url: { type: 'string' }, 'ca-file': { type: 'string' }, host: { type: 'string' }, 'hosts-file': { type: 'string' },
    'key-file': { type: 'string' }, 'public-key-file': { type: 'string' }, 'dry-run': { type: 'boolean' }, help: { type: 'boolean' },
    profile: { type: 'string' }, backend: { type: 'string' }, 'backend-gw': { type: 'string' }, model: { type: 'string' }, timeout: { type: 'string' }, 'agent-timeout': { type: 'string' },
    'memory-mib': { type: 'string' }, 'max-concurrent-agents': { type: 'string' },
    'cpu-percent': { type: 'string' },
    'max-agents': { type: 'string' },
    'sandbox-cpu-seconds': { type: 'string' }, 'sandbox-wall-seconds': { type: 'string' },
    'policy-access-resolved': { type: 'boolean' },
    'exclude-dir': { type: 'string', multiple: true },
    output: { type: 'string' }, detach: { type: 'boolean' }, json: { type: 'boolean' }, details: { type: 'boolean' }, 'max-workspace-mib': { type: 'string' }
  } });
  if (values.help || positionals.length === 0) { print(help); return; }
  if ((values.url || values['ca-file']) && positionals[0] !== 'gateway') throw new Error('--url and --ca-file apply only to gateway set');
  if (positionals[0] === 'gateway') {
    if (values['dry-run']) throw new Error('--dry-run is not supported for gateway commands');
    if (positionals[1] === 'list') {
      if (positionals.length !== 2 || values.url || values['ca-file']) throw new Error('Use gateway list [--json]');
      const gateways = await listGateways();
      if (values.json) print(JSON.stringify(gateways, null, 2));
      else if (!gateways.length) print('No gateways configured. Add one with: auditctl gateway set NAME --url HTTPS_URL');
      else {
        print('NAME\tURL\tCA');
        for (const gateway of gateways) print(gateway.error ? `${gateway.name}\t${gateway.error}` : `${gateway.name}\t${gateway.base_url}\t${gateway.custom_ca ? 'custom' : 'system'}`);
      }
      return;
    }
    if (positionals[1] !== 'set' || positionals.length !== 3 || !values.url) throw new Error('Use gateway set NAME --url HTTPS_URL [--ca-file PATH]');
    gatewayName(positionals[2]);
    const config = validateGateway({ base_url: values.url, ...(values['ca-file'] ? { ca_pem: await readFile(values['ca-file'], 'utf8') } : {}) });
    const token = await promptPassword(process.stdin, process.stderr, 'Gateway token (hidden): ');
    await saveGateway(positionals[2], config, token);
    print(`Gateway ${positionals[2]} saved locally; token stored in macOS Keychain.`);
    return;
  }
  if (values['backend-gw'] !== undefined && !['run', 'resume'].includes(positionals[0])) throw new Error('--backend-gw is supported only for new runs');
  if (values['exclude-dir'] && !['preview', 'run'].includes(positionals[0])) throw new Error('--exclude-dir is supported only for preview and run');
  if (['preview', 'run', 'start', 'resume', 'status', 'logs', 'fetch', 'cancel'].includes(positionals[0])) {
    const [action, target, ...extra] = positionals;
    if (!target || extra.length) throw new Error('Supply exactly one workspace path or run ID');
    const resources = { memoryMib: values['memory-mib'], maxConcurrentAgents: values['max-concurrent-agents'], agentTimeout: values['agent-timeout'], cpuPercent: values['cpu-percent'], sandboxCpuSeconds: values['sandbox-cpu-seconds'], sandboxWallSeconds: values['sandbox-wall-seconds'], maxAgents: values['max-agents'] };
    if (action === 'run') runOptions({ ...resources, profile: values.profile, timeout: values.timeout, backend: values.backend, backendGw: values['backend-gw'], model: values.model });
    if (values['dry-run'] && !['preview', 'run'].includes(action)) throw new Error('--dry-run is supported for preview/run, not ' + action);
    if (action === 'preview' || values['dry-run']) {
      const snapshot = await snapshotWorkspace(target, { includeData: false, hostsFile: values['hosts-file'], maxWorkspaceMib: values['max-workspace-mib'], excludeDirs: values['exclude-dir'] });
      if (values.json) print(JSON.stringify(snapshot.manifest, null, 2));
      else {
        print(`${snapshot.manifest.files.length} files, ${(snapshot.manifest.total_bytes / 1024 / 1024).toFixed(2)} MiB (${snapshot.manifest.total_bytes} bytes)`);
        if (values.details) {
          for (const file of snapshot.manifest.files) print(JSON.stringify(file.path));
        }
        print('Git ignore rules and built-in credential exclusions applied. Symlinks and submodules are rejected.');
        if (values['dry-run']) print('Dry run: no VM connection or model request.');
        if (values['dry-run'] && action === 'run') print(JSON.stringify(runOptions({ ...resources, profile: values.profile, timeout: values.timeout, backend: values.backend, backendGw: values['backend-gw'], model: values.model })));
      }
      return;
    }
    if (!values.host) throw new Error('--host is required');
    const host = await loadHost(values.host, values['hosts-file']);
    if (action === 'run') {
      await runAudit(host, target, { profile: values.profile, backend: values.backend, backendGw: values['backend-gw'], model: values.model, timeout: values.timeout,
        detach: values.detach, output: values.output, hostsFile: values['hosts-file'], hostAlias: values.host, maxWorkspaceMib: values['max-workspace-mib'], excludeDirs: values['exclude-dir'], ...resources });
    } else {
      if (!validRunId(target)) throw new Error('Invalid run ID');
      if (action === 'resume') {
        if (values['backend-gw'] !== undefined || values.backend || values.model || values.profile || values['memory-mib'] || values['max-concurrent-agents'] || values['agent-timeout'] !== undefined || values['cpu-percent'] !== undefined || values['sandbox-cpu-seconds'] !== undefined || values['sandbox-wall-seconds'] !== undefined || values['max-agents'] !== undefined) throw new Error('Resume preserves the original backend, gateway, model, profile, resources, total agent budget, sandbox limits and agent timeout; only overall timeout may change');
        await resumeAudit(host, target, { timeout: values.timeout, detach: values.detach, output: values.output,
          hostAlias: values.host, policyAccessResolved: values['policy-access-resolved'] });
      } else if (action === 'start') print(JSON.stringify(await startAudit(host, target), null, 2));
      else if (action === 'fetch') print(JSON.stringify(await fetchRun(host, target, values.output), null, 2));
      else {
        const result = await remoteRequest(host, { action, run_id: target });
        print(action === 'logs' ? result.log : JSON.stringify(result, null, 2));
      }
    }
    return;
  }
  const command = positionals.join(' ');
  if (!['credentials set', 'credentials delete', 'remote check', 'remote doctor', 'remote provision', 'remote prepare-worker', 'remote bootstrap', 'remote codex login'].includes(command)) throw new Error('Unknown command. Use --help');
  if (values['dry-run'] && !['remote provision', 'remote prepare-worker', 'remote bootstrap', 'remote codex login'].includes(command)) throw new Error('--dry-run is not supported for ' + command);
  if (!values.host) throw new Error('--host is required');
  const host = await loadHost(values.host, values['hosts-file']);
  if (command === 'remote prepare-worker') {
    if (values['dry-run']) print(prepareWorkerScript);
    else await withSSH(host, execute => execute(prepareWorkerScript, { sudo: true }));
  } else if (command === 'remote doctor') {
    print(JSON.stringify(await remoteRequest(host, { action: 'doctor' }), null, 2));
  } else if (command === 'credentials set') {
    if (host.auth_type === 'password' && values['key-file']) throw new Error('--key-file does not apply to password hosts');
    if (host.auth_type === 'ssh-key' && !values['key-file']) throw new Error('--key-file is required');
    const secret = host.auth_type === 'password' ? await promptPassword() : await readFile(values['key-file'], 'utf8');
    if (host.auth_type === 'ssh-key') validatePrivateKey(secret);
    await keyring('set', host, secret);
    print(`Credential saved for ${values.host}`);
  } else if (command === 'credentials delete') {
    await keyring('delete', host);
    print(`Credential deleted for ${values.host}`);
  } else if (command === 'remote provision') {
    if (!values['public-key-file']) throw new Error('--public-key-file is required');
    const script = provisionScript(await readFile(values['public-key-file'], 'utf8'));
    if (values['dry-run']) print(script);
    else await withSSH(host, execute => execute(script, { sudo: true }));
  } else if (['remote bootstrap', 'remote codex login'].includes(command) && values['dry-run']) {
    print(command === 'remote bootstrap' ? bootstrapScript : codexLoginScript);
  } else {
    const script = command === 'remote codex login' ? codexLoginScript : command === 'remote check' ? 'set -eu\nuname -s\nid -un\n' : bootstrapScript;
    await withSSH(host, execute => execute(script));
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href) {
  main().catch(error => { console.error(safeTerminal(`auditctl: ${error.message}`)); process.exitCode = 1; });
}
