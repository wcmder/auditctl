// Explicit integration test: node scripts/vm-smoke.js --host audit-vm
import { readFile } from 'node:fs/promises';
import { deflateSync } from 'node:zlib';
import { parseArgs } from 'node:util';
import { loadHost } from '../src/config.js';
import { withSSH } from '../src/ssh.js';
import { runtimeLock } from '../src/runtime-lock.js';

const { values } = parseArgs({ options: { host: { type: 'string' }, 'hosts-file': { type: 'string' } } });
if (!values.host) throw new Error('--host is required');
const encode = text => deflateSync(Buffer.from(text)).toString('base64');
const worker = await readFile(new URL('../worker/audit_worker.py', import.meta.url), 'utf8');
const smoke = await readFile(new URL('../test/vm_smoke.py', import.meta.url), 'utf8');
const script = `import base64,zlib,types,json
worker=types.ModuleType('auditctl_integration_worker')
worker.CODE=zlib.decompress(base64.b64decode('${encode(worker)}')).decode()
exec(compile(worker.CODE,'<trusted-worker>','exec'),worker.__dict__)
exec(compile(zlib.decompress(base64.b64decode('${encode(smoke)}')).decode(),'<trusted-smoke>','exec'))
print(json.dumps(run_vm_smoke(worker, json.loads('${JSON.stringify(runtimeLock)}')),indent=2))
`;
const quote = text => `'${text.replaceAll("'", "'\\''")}'`;
const host = await loadHost(values.host, values['hosts-file']);
console.log(await withSSH(host, execute => execute.request('python3 -c ' + quote(script), '')));
