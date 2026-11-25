import { createConnection } from 'node:net';
import { promptKind, hostAnswer, readTerminalLine } from '../src/ssh-prompt.js';

// OpenSSH consumes stdout. Do not log the response or copy it into arguments/env.
const prompt = process.argv[2] ?? '';
const kind = promptKind(prompt);
if (kind === 'host') {
  // Host confirmation must never request or consume the stored login password.
  if (process.env.AUDITCTL_INTERACTIVE !== '1') process.exitCode = 1;
  else {
    try { process.stdout.write(hostAnswer(prompt, readTerminalLine)); }
    catch { process.exitCode = 1; }
  }
} else if (kind === 'password') {
  const connection = createConnection(process.env.AUDITCTL_PASSWORD_SOCKET);
  connection.setTimeout(5000, () => connection.destroy(new Error('Timed out')));
  connection.on('data', chunk => process.stdout.write(chunk));
  connection.on('error', () => { process.exitCode = 1; });
} else {
  process.exitCode = 1;
}
