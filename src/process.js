import { spawn } from 'node:child_process';

export function run(command, args, { input, env = process.env, inherit = false } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { env, stdio: ['pipe', inherit ? 'inherit' : 'pipe', inherit ? 'inherit' : 'pipe'] });
    let stdout = '', stderr = '';
    child.stdout?.on('data', chunk => { stdout += chunk; });
    child.stderr?.on('data', chunk => { stderr += chunk; });
    child.on('error', reject);
    child.stdin.on('error', () => {});
    child.on('close', code => code === 0 ? resolve(stdout) : reject(new Error(`${command} failed (${code})${stderr ? `: ${stderr.trim()}` : ''}`)));
    child.stdin.end(input);
  });
}
