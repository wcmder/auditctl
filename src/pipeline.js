import { print, safeTerminal, blueRunSummary } from './terminal.js';
import { createHash, randomUUID } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { basename, resolve, relative } from 'node:path';
import { run } from './process.js';
import { withSSH } from './ssh.js';
import { runtimeLock } from './runtime-lock.js';
import { controlPayload } from './control-payload.js';
const loadControlPayload = controlPayload();
import { gatewayForJob } from './gateways.js';
import { resolveHostsFile } from './config.js';

const quote = text => `'${text.replaceAll("'", "'\\''")}'`;
export const validRunId = id => /^run-[0-9a-f]{32}$/.test(id);
export function resourceOptions(options = {}) {
  const memoryMib = Number(options.memoryMib ?? 4096);
  const maxConcurrentAgents = Number(options.maxConcurrentAgents ?? 4);
  const cpuPercent = Number(options.cpuPercent ?? 100);
  if (!Number.isInteger(memoryMib) || memoryMib < 512 || memoryMib > 65536) throw new Error('--memory-mib must be an integer between 512 and 65536');
  if (!Number.isInteger(maxConcurrentAgents) || maxConcurrentAgents < 1 || maxConcurrentAgents > 8) throw new Error('--max-concurrent-agents must be an integer between 1 and 8');
  if (!Number.isInteger(cpuPercent) || cpuPercent < 1 || cpuPercent > 6400) throw new Error('--cpu-percent must be an integer between 1 and 6400');
  return { memory_mib: memoryMib, max_concurrent_agents: maxConcurrentAgents, cpu_percent: cpuPercent };
}
export function timeoutSeconds(minutes, flag = '--timeout') {
  const value = Number(minutes);
  if (!Number.isInteger(value) || value < 1 || value > 240) throw new Error(`${flag} must be an integer between 1 and 240 minutes`);
  return value * 60;
}

export function runOptions(options = {}) {
  const resources = resourceOptions(options);
  const profile = options.profile ?? 'standard';
  if (!['quick', 'standard', 'deep'].includes(profile)) throw new Error('Profile must be quick, standard or deep');
  const timeout = timeoutSeconds(options.timeout ?? 180);
  const agentTimeout = timeoutSeconds(options.agentTimeout ?? 20, '--agent-timeout');
  const maxAgents = Number(options.maxAgents ?? 128);
  if (!Number.isInteger(maxAgents) || maxAgents < 8 || maxAgents > 1024) throw new Error('--max-agents must be an integer between 8 and 1024');
  const sandboxCpu = Number(options.sandboxCpuSeconds ?? 120);
  const sandboxWall = Number(options.sandboxWallSeconds ?? 180);
  for (const [flag, value] of [['--sandbox-cpu-seconds', sandboxCpu], ['--sandbox-wall-seconds', sandboxWall]]) {
    if (!Number.isInteger(value) || value < 1 || value > 3600) throw new Error(`${flag} must be an integer between 1 and 3600 seconds`);
  }
  const gatewayName = options.backendGw;
  if (gatewayName !== undefined && (typeof gatewayName !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/.test(gatewayName))) throw new Error('--backend-gw must be a gateway name of 1–64 letters, digits, underscores or hyphens');
  const backend = options.backend ?? (gatewayName !== undefined ? 'gateway' : 'codex');
  if (gatewayName !== undefined && backend !== 'gateway') throw new Error('--backend-gw requires the gateway backend');
  if (!['codex', 'gateway'].includes(backend)) throw new Error('--backend must be codex or gateway');
  if (backend === 'gateway' && options.model === undefined) throw new Error('--model is required for the gateway backend');
  const model = options.model === undefined ? 'gpt-6-sol' : options.model;
  if (model !== undefined && (typeof model !== 'string' || !model || model.length > 200 || /\s|[\x00-\x1f\x7f]/u.test(model))) throw new Error('--model must be a nonempty model ID without whitespace');
  return { ...resources, backend, ...(gatewayName !== undefined ? { gateway_name: gatewayName } : {}), profile, max_agents: maxAgents, timeout_seconds: timeout, agent_timeout_seconds: agentTimeout,
    sandbox_cpu_seconds: sandboxCpu, sandbox_wall_seconds: sandboxWall, ...(model !== undefined ? { model } : {}) };
}
const DOWNLOAD_NAMES = new Set(['run-metadata.json', 'architecture.md', 'coverage-ledger.json', 'findings.json', 'REPORT.md', 'FINDINGS-DETAIL.md', 'NEEDS-VALIDATION.md', 'job.json', 'manifest.json', 'runtime-lock.json', 'audit-evidence.json', 'validation.json', 'events.jsonl', 'checks.jsonl', 'checkpoint.json']);

export async function snapshotWorkspace(workspace, { includeData = true, hostsFile = 'hosts.json', output, maxWorkspaceMib = 64, excludeDirs = [] } = {}) {
  const limit = Number(maxWorkspaceMib);
  if (!Number.isInteger(limit) || limit < 1 || limit > 128) throw new Error('--max-workspace-mib must be an integer between 1 and 128');
  const root = resolve(workspace);
  const exclusions = [relative(root, resolveHostsFile(hostsFile))];
  if (output && !relative(root, resolve(output)).startsWith('..')) {
    throw new Error('Choose an output directory outside the audited workspace, or use the default audit-results directory');
  }
  const response = await run('python3', [fileURLToPath(new URL('../helpers/snapshot.py', import.meta.url))], {
    input: JSON.stringify({ workspace: root, exclude: exclusions, exclude_dirs: excludeDirs, include_data: includeData, max_workspace_mib: limit }),
    maxOutput: 192 * 1024 * 1024
  });
  return JSON.parse(response);
}

export async function remoteRequest(host, request) {
  if (request.run_id && !validRunId(request.run_id)) throw new Error('Invalid run ID');
  const launcher = await loadControlPayload();
  const output = await withSSH(host, execute => execute.request(`python3 -c ${quote(launcher)}`, JSON.stringify({ ...request, runtime_lock: runtimeLock }), request.action === 'fetch' ? { maxOutput: Infinity } : {}));
  let response;
  try { response = JSON.parse(output); }
  catch { throw new Error('VM returned an invalid worker response'); }
  if (!response.ok) throw new Error(response.error || 'Remote worker failed');
  return response.result;
}

export async function saveResults(result, destination) {
  if (!result.job || !validRunId(result.job.run_id) || !Array.isArray(result.files)) throw new Error('Invalid results response');
  if (!['completed', 'incomplete', 'cancelled'].includes(result.job.status)) throw new Error('Results are not in a terminal state');
  // Validate the complete response before creating anything on disk.
  const seen = new Set();
  const entries = result.files.map(file => {
    if (!DOWNLOAD_NAMES.has(file.name) || seen.has(file.name)) throw new Error('Unsafe or duplicate result filename');
    seen.add(file.name);
    if (typeof file.data !== 'string' || !/^[A-Za-z0-9+/]*={0,2}$/.test(file.data)) throw new Error('Invalid result encoding');
    const data = Buffer.from(file.data, 'base64');
    if (createHash('sha256').update(data).digest('hex') !== file.sha256) throw new Error('Result checksum mismatch');
    return { name: file.name, data };
  });
  const required = ['job.json', 'manifest.json', 'REPORT.md', 'run-metadata.json'];
  if (required.some(name => !seen.has(name))) throw new Error('Result bundle is missing required files');
  const jobFile = JSON.parse(entries.find(file => file.name === 'job.json').data);
  if (jobFile.run_id !== result.job.run_id || jobFile.status !== result.job.status) throw new Error('Result status mismatch');
  if (result.job.status === 'completed') {
    for (const name of ['architecture.md', 'coverage-ledger.json', 'findings.json', 'FINDINGS-DETAIL.md', 'NEEDS-VALIDATION.md']) {
      if (!seen.has(name)) throw new Error('Completed result bundle is missing ' + name);
    }
    const validation = entries.find(file => file.name === 'validation.json');
    if (!validation || JSON.parse(validation.data).valid !== true) throw new Error('Completed report lacks successful validation');
  }
  const root = resolve(destination);
  await run('python3', [fileURLToPath(new URL('../helpers/save_results.py', import.meta.url))], {
    input: JSON.stringify({ target: root, files: result.files })
  });
  return root;
}

export async function fetchRun(host, runId, output) {
  const result = await remoteRequest(host, { action: 'fetch', run_id: runId });
  if (result.job?.run_id !== runId) throw new Error('VM returned results for a different run');
  const directory = resultDirectory(result, output);
  const path = await saveResults(result, directory);
  return { path, job: result.job };
}

export function resultDirectory(result, output) {
  const runId = result.job?.run_id;
  if (!validRunId(runId)) throw new Error('Invalid result run ID');
  const attempt = result.job.attempt ?? 0;
  if (!Number.isInteger(attempt) || attempt < 0 || attempt > 32) throw new Error('Invalid result attempt');
  if (output) return resolve(output);
  const file = result.files?.find(file => file.name === 'manifest.json');
  if (!file) throw new Error('Result bundle is missing manifest.json');
  const manifest = JSON.parse(Buffer.from(file.data, 'base64').toString('utf8'));
  // The VM-supplied project name is a label, never a filesystem path.
  const project = (typeof manifest.repo === 'string' ? manifest.repo : '')
    .replace(/[^A-Za-z0-9._-]+/g, '-').slice(0, 80).replace(/^[._-]+|[._-]+$/g, '') || 'project';
  return resolve('audit-results', `${project}-${runId}${attempt ? `-attempt-${attempt}` : ''}`);
}

export function formatProgress(job, now = Date.now()) {
  const elapsed = Math.max(0, Math.floor(now / 1000 - (job.started_at ?? job.created_at)));
  const parts = [`Audit ${job.status} (${Math.floor(elapsed / 60)}m ${elapsed % 60}s elapsed)`];
  if (job.auth_preflight?.status === 'checking') parts.push('checking model authentication');
  if (job.coordinator_pass > 1) parts.push(`coordinator pass ${job.coordinator_pass}`);
  if (job.continuation?.pending_units) parts.push(`${job.continuation.pending_units} coverage units queued for this pass`);
  const p = job.progress;
  if (p) {
    const a = p.agents;
    parts.push(`agents: ${a.running} running${p.running_purposes?.length ? ' (' + p.running_purposes.join(', ') + ')' : ''}, ${a.completed} completed, ${a.failed} failed`);
    parts.push(`${p.source_files_read} source files read`, `${p.reports_written}/7 reports written`);
    if (p.last_activity) {
      const age = Math.max(0, Math.floor(now / 1000 - p.last_activity.at));
      parts.push(`last tool: ${p.last_activity.tool} ${age}s ago`);
    }
  }
  return parts.join('; ');
}

function colorAuditStatus(message, status, color = process.stdout.isTTY === true && process.env.NO_COLOR === undefined && process.env.TERM !== 'dumb') {
  return color ? `\x1b[${status === 'completed' ? 32 : 31}m${message}\x1b[0m` : message;
}

export function formatAuditOutcome(job, color) {
  const message = `Audit ${job.status}${job.reason ? ': ' + job.reason : ''}`;
  return colorAuditStatus(safeTerminal(message), job.status, color);
}

export async function waitForAuthentication(host, runId, timeout, {
  request = remoteRequest, pause = () => new Promise(resolve => setTimeout(resolve, 2000)), now = Date.now
} = {}) {
  const deadline = now() + (timeout + 120) * 1000;
  while (now() < deadline) {
    const job = await request(host, { action: 'status', run_id: runId });
    if (job.auth_preflight?.status === 'passed') return job;
    if (job.auth_preflight?.status === 'failed' || ['completed', 'incomplete', 'cancelled'].includes(job.status)) return job;
    await pause();
  }
  throw new Error(`Stopped waiting for authentication; inspect auditctl status ${runId} before retrying`);
}

export async function runAudit(host, workspace, options = {}) {
  const resources = runOptions(options);
  const { profile, timeout_seconds: timeout } = resources;
  const credential = await gatewayForJob(resources);
  const snapshot = await snapshotWorkspace(workspace, { hostsFile: options.hostsFile, output: options.output, maxWorkspaceMib: options.maxWorkspaceMib, excludeDirs: options.excludeDirs });
  if (!snapshot.manifest.files.length) throw new Error('Workspace contains no eligible files');
  const runId = 'run-' + randomUUID().replaceAll('-', '');
  print(`Checking VM authentication for ${runId}...`);
  await remoteRequest(host, { action: 'upload', run_id: runId, snapshot, profile, timeout_seconds: timeout, model: options.model, ...resources });
  await remoteRequest(host, { action: 'start', run_id: runId, ...credential });
  const checked = await waitForAuthentication(host, runId, timeout);
  if (checked.auth_preflight?.status !== 'passed') {
    print(`Authentication check failed: ${checked.reason || checked.auth_preflight?.reason_code || 'VM job stopped before authentication completed'}`);
    if (options.detach) { process.exitCode = 2; return checked; }
    return waitForRun(host, runId, timeout, options);
  }
  print(`Authentication check passed: ${resources.backend === 'gateway' ? 'Gateway authentication and tool calling' : 'Codex login and model request'} succeeded (${resources.model}; ${resources.backend === 'gateway' ? 'gateway tools verified' : 'Daybreak enabled'}).`);
  console.log(blueRunSummary(`${safeTerminal(basename(resolve(workspace)))} Audit ${runId}: ${snapshot.manifest.files.length} files, ${snapshot.manifest.total_bytes} bytes; profile ${profile}; memory ${resources.memory_mib} MiB; CPU ${resources.cpu_percent}%; up to ${resources.max_concurrent_agents} concurrent agents; max ${resources.max_agents} total agents; timeout ${timeout / 60} min; agent timeout ${resources.agent_timeout_seconds / 60} min`));
  print(`Started on VM. Reconnect with: auditctl status ${runId} --host ${options.hostAlias}`);
  if (options.detach) return checked;
  return waitForRun(host, runId, timeout, options);
}

export async function startAudit(host, runId) {
  const current = await remoteRequest(host, { action: 'status', run_id: runId });
  return remoteRequest(host, { action: 'start', run_id: runId, ...await gatewayForJob(current) });
}

export async function resumeAudit(host, runId, options = {}) {
  const request = { action: 'resume', run_id: runId, policy_access_resolved: options.policyAccessResolved === true };
  if (options.timeout !== undefined) {
    request.timeout_seconds = timeoutSeconds(options.timeout);
  }
  const current = await remoteRequest(host, { action: 'status', run_id: runId });
  Object.assign(request, await gatewayForJob(current));
  const job = await remoteRequest(host, request);
  print(`Resumed ${runId}: attempt ${job.attempt}; timeout ${job.timeout_seconds / 60} min`);
  print(`Reconnect with: auditctl status ${runId} --host ${options.hostAlias}`);
  if (options.detach) return job;
  return waitForRun(host, runId, job.timeout_seconds, options);
}

async function waitForRun(host, runId, timeout, options) {
  let last;
  let lastUpdate = 0;
  const deadline = Date.now() + (timeout + 180) * 1000;
  while (Date.now() < deadline) {
    const job = await remoteRequest(host, { action: 'status', run_id: runId });
    const terminal = ['completed', 'incomplete', 'cancelled'].includes(job.status);
    if (job.status !== last || Date.now() - lastUpdate >= 30000) {
      console.log(terminal ? formatAuditOutcome(job) : safeTerminal(formatProgress(job)));
      last = job.status;
      lastUpdate = Date.now();
    }
    if (['completed', 'incomplete', 'cancelled'].includes(job.status)) {
      const result = await fetchRun(host, runId, options.output);
      print(`Results saved to ${result.path}`);
      if (job.status !== 'completed') process.exitCode = 2;
      return job;
    }
    await new Promise(resolve => setTimeout(resolve, 10000));
  }
  throw new Error(`Stopped waiting; the VM job may still be running. Use auditctl status ${runId} --host ${options.hostAlias}`);
}
