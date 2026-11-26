import { run } from './process.js';
import { keyring } from './keyring.js';
import { validatePrivateKey } from './private-key.js';
import { withPassword, validatePassword } from './password.js';

const quote = text => `'${text.replaceAll("'", "'\\''")}'`;

export function remoteExecution(script, { sudo = false, password } = {}) {
  if (sudo && password !== undefined) {
    validatePassword(password);
    return {
      command: `sudo -S -k -p '' -- sh -c ${quote(`exec </dev/null\n${script}`)}`,
      input: `${password}\n`
    };
  }
  return { command: 'sh -s', input: script };
}

function executeWith(host, env, password) {
  const execute = (script, { sudo = false } = {}) => {
    const execution = remoteExecution(script, { sudo: sudo && host.username !== 'root', password });
    return run('ssh', [...sshArgs(host), execution.command], { input: execution.input, env, inherit: true });
  };
  execute.request = (command, input, { maxOutput } = {}) => run('ssh', [...sshArgs(host), command], { input, env, ...(maxOutput !== undefined ? { maxOutput } : {}) });
  return execute;
}

export function sshArgs(host, { interactive = process.stdin.isTTY === true } = {}) {
  const password = host.auth_type === 'password';
  return ['-F', '/dev/null', '-p', String(host.port), '-l', host.username,
    '-o', interactive ? 'StrictHostKeyChecking=ask' : 'StrictHostKeyChecking=yes',
    '-o', password || interactive ? 'BatchMode=no' : 'BatchMode=yes',
    '-o', 'ForwardAgent=no', '-o', 'ClearAllForwardings=yes',
    '-o', password ? 'PreferredAuthentications=password' : 'PreferredAuthentications=publickey',
    '-o', 'NumberOfPasswordPrompts=1', '-o', 'KbdInteractiveAuthentication=no',
    '-o', password ? 'PubkeyAuthentication=no' : 'PubkeyAuthentication=yes', '-o', 'IdentityFile=none',
    '-o', 'ConnectTimeout=15', host.hostname];
}

export async function withSSH(host, operation) {
  if (host.auth_type === 'password') {
    const password = await keyring('get', host);
    return withPassword(password, env => operation(executeWith(host, env, password)));
  }
  const output = await run('ssh-agent', ['-s']);
  const socket = output.match(/SSH_AUTH_SOCK=([^;]+);/)?.[1];
  const pid = output.match(/SSH_AGENT_PID=(\d+);/)?.[1];
  if (!socket || !pid) throw new Error('Could not initialize isolated SSH agent');
  const env = { ...process.env, SSH_AUTH_SOCK: socket, SSH_AGENT_PID: pid, SSH_ASKPASS: '/usr/bin/false', SSH_ASKPASS_REQUIRE: 'never' };
  try {
    const secret = await keyring('get', host);
    validatePrivateKey(secret);
    await run('ssh-add', ['-t', '300', '-'], { input: secret, env });
    return await operation(executeWith(host, env));
  } finally {
    await run('ssh-agent', ['-k'], { env }).catch(() => {});
  }
}
