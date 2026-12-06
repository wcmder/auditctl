import { readFile } from 'node:fs/promises';
import { deflateSync } from 'node:zlib';
import { run } from './process.js';

// One immutable, syntax-checked control program per foreground invocation.
export function controlPayload(source = new URL('../worker/audit_worker.py', import.meta.url)) {
  let pending;
  return () => pending ??= (async () => {
    const code = await readFile(source, 'utf8');
    await run('python3', ['-c', "import sys; compile(sys.stdin.read(), '<auditctl-worker>', 'exec')"], { input: code });
    const encoded = deflateSync(Buffer.from(code)).toString('base64');
    return `import base64,zlib\nCODE=zlib.decompress(base64.b64decode('${encoded}')).decode('utf8')\nexec(compile(CODE,'<auditctl-worker>','exec'))`;
  })();
}
