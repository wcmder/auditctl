import { createServer } from 'node:net';
import { mkdtemp, chmod, writeFile, rm } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
import { StringDecoder } from 'node:string_decoder';

export function validatePassword(password) {
  if (!password || /[\r\n\0]/.test(password)) throw new Error('Password must be nonempty and contain no newline or NUL');
  return password;
}

export function promptPassword(input = process.stdin, output = process.stderr, label = 'SSH password (hidden): ') {
  if (!input.isTTY || !input.setRawMode) throw new Error('Password entry requires an interactive terminal');
  return new Promise((resolve, reject) => {
    const wasRaw = input.isRaw;
    let secret = '';
    const decoder = new StringDecoder('utf8');
    const finish = error => {
      input.off('data', onData);
      input.off('end', onEnd);
      input.setRawMode(Boolean(wasRaw));
      input.pause();
      output.write('\n');
      if (error) reject(error);
      else { try { resolve(validatePassword(secret)); } catch (error) { reject(error); } }
    };
    const onEnd = () => finish(new Error('Password entry ended'));
    const onData = chunk => {
      for (const character of decoder.write(chunk)) {
        if (character === '\u0003' || character === '\u0004') { finish(new Error('Password entry cancelled')); return; }
        if (character === '\r' || character === '\n') { finish(); return; }
        if (character === '\u007f' || character === '\b') secret = [...secret].slice(0, -1).join('');
        else secret += character;
      }
    };
    output.write(label);
    input.setRawMode(true);
    input.on('data', onData);
    input.once('end', onEnd);
    input.resume();
  });
}

const quote = text => `'${text.replaceAll("'", "'\\''")}'`;

// The socket and launcher hold no secrets on disk. Only the server holds the password.
export async function withPassword(password, operation) {
  validatePassword(password);
  const directory = await mkdtemp('/tmp/auditctl-');
  const socketPath = join(directory, 's');
  const launcher = join(directory, 'askpass');
  let served = false;
  const sockets = new Set();
  const server = createServer(socket => {
    sockets.add(socket);
    socket.on('error', () => {});
    socket.on('close', () => sockets.delete(socket));
    if (served) { socket.destroy(); return; }
    served = true;
    socket.end(password);
  });
  try {
    await chmod(directory, 0o700);
    await writeFile(launcher, `#!/bin/sh\nexec ${quote(process.execPath)} ${quote(fileURLToPath(new URL('../helpers/askpass.js', import.meta.url)))} "$@"\n`, { mode: 0o700, flag: 'wx' });
    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(socketPath, resolve);
    });
    await chmod(socketPath, 0o600);
    const env = { ...process.env, SSH_ASKPASS: launcher, SSH_ASKPASS_REQUIRE: 'force', DISPLAY: 'auditctl', AUDITCTL_PASSWORD_SOCKET: socketPath, AUDITCTL_INTERACTIVE: process.stdin.isTTY === true ? '1' : '0' };
    delete env.SSH_AUTH_SOCK;
    delete env.SSH_AGENT_PID;
    return await operation(env);
  } finally {
    for (const socket of sockets) socket.destroy();
    if (server.listening) await new Promise(resolve => server.close(resolve));
    await rm(directory, { recursive: true, force: true });
  }
}
