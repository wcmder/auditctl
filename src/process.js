import { spawn } from 'node:child_process';

export function run(command, args, { input, env = process.env, inherit = false, maxOutput = 80 * 1024 * 1024 } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { env, stdio: ['pipe', inherit ? 'inherit' : 'pipe', inherit ? 'inherit' : 'pipe'] });
    let stdout = '', stderr = '';
    let bytes = 0;
    const collect = (chunk, output) => {
      bytes += chunk.length;
      if (bytes > maxOutput) { child.kill('SIGKILL'); reject(new Error(`${command} output exceeded its limit`)); return; }
      if (output) stdout += chunk;
      else stderr += chunk;
    };
    child.stdout?.on('data', chunk => collect(chunk, true));
    child.stderr?.on('data', chunk => collect(chunk, false));
    child.on('error', reject);
    child.stdin.on('error', () => {});
    child.on('close', code => code === 0 ? resolve(stdout) : reject(new Error(`${command} failed (${code})${stderr ? `: ${stderr.trim()}` : ''}`)));
    child.stdin.end(input);
  });
}
