import { openSync, readSync, writeSync, closeSync } from 'node:fs';

export function promptKind(prompt) {
  if (/Are you sure you want to continue connecting \(yes\/no(?:\/\[fingerprint\])?\)\?/.test(prompt) || /^Please type 'yes',?/.test(prompt)) return 'host';
  if (/^[^\r\n]+password:\s*$/i.test(prompt)) return 'password';
  return 'unknown';
}

export function hostAnswer(prompt, readLine) {
  const answer = readLine(prompt).trim();
  if (answer.toLowerCase() === 'yes') return 'yes';
  if (/^SHA256:[A-Za-z0-9+/]+={0,2}$/.test(answer)) return answer;
  return 'no';
}

export function readTerminalLine(prompt) {
  const tty = openSync('/dev/tty', 'r+');
  try {
    writeSync(tty, prompt);
    const byte = Buffer.alloc(1);
    let answer = '';
    while (answer.length < 1024) {
      if (readSync(tty, byte, 0, 1, null) === 0) return '';
      if (byte[0] === 10 || byte[0] === 13) return answer;
      answer += byte.toString('utf8');
    }
    return '';
  } finally {
    closeSync(tty);
  }
}
