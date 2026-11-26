// Run repository tests on the VM with no model requests or host credentials mounted.
import { readdir, lstat, readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { resolve, join } from 'node:path';
import { parseArgs } from 'node:util';
import { loadHost } from '../src/config.js';
import { withSSH } from '../src/ssh.js';

const { values } = parseArgs({ options: { host: { type: 'string' }, 'hosts-file': { type: 'string' } } });
if (!values.host) throw new Error('--host is required');
const root = fileURLToPath(new URL('../', import.meta.url));
const files = [];
let total = 0;
async function collect(relative) {
  const path = resolve(root, relative);
  const stat = await lstat(path);
  if (stat.isSymbolicLink()) throw new Error('Test source symlinks are not supported');
  if (stat.isDirectory()) {
    for (const name of await readdir(path)) if (name !== '__pycache__') await collect(join(relative, name));
  } else {
    if (!stat.isFile() || stat.nlink !== 1 || stat.size > 2 * 1024 * 1024) throw new Error('Unsafe test source');
    const data = await readFile(path);
    total += data.length;
    if (total > 8 * 1024 * 1024) throw new Error('Test source exceeds 8 MiB');
    files.push({ path: relative, data: data.toString('base64'), executable: Boolean(stat.mode & 0o111) });
  }
}
for (const name of ['src', 'worker', 'helpers', 'test', 'package.json', 'runtime-lock.json']) await collect(name);
const script = `import base64,json,os,pathlib,subprocess,sys,tempfile,uuid
files=json.load(sys.stdin)
with tempfile.TemporaryDirectory(prefix='auditctl-sandbox-tests-') as temporary:
 source=pathlib.Path(temporary)/'source';source.mkdir()
 for item in files:
  relative=pathlib.PurePosixPath(item['path'])
  if relative.is_absolute() or any(p in ('.','..') for p in relative.parts): raise ValueError('Unsafe test path')
  target=source/relative;target.parent.mkdir(parents=True,exist_ok=True)
  target.write_bytes(base64.b64decode(item['data'],validate=True));target.chmod(0o500 if item['executable'] else 0o400)
 bwrap=['/usr/bin/bwrap','--unshare-all','--new-session','--die-with-parent','--cap-drop','ALL','--clearenv',
 '--ro-bind','/usr','/usr','--ro-bind','/bin','/bin','--ro-bind','/lib','/lib','--ro-bind-try','/lib64','/lib64',
 '--ro-bind','/opt/auditctl/node','/toolchain','--ro-bind',str(source),'/source',
 '--dir','/dev','--dev-bind','/dev/null','/dev/null','--dev-bind','/dev/zero','/dev/zero','--dev-bind','/dev/urandom','/dev/urandom',
 '--proc','/proc','--remount-ro','/proc','--size','134217728','--tmpfs','/scratch','--symlink','/scratch/tmp','/tmp','--remount-ro','/',
 '--setenv','PATH','/toolchain/bin:/usr/bin:/bin','--setenv','HOME','/scratch/home','--setenv','TMPDIR','/scratch/tmp','--setenv','LANG','C.UTF-8',
 '--','/usr/bin/prlimit','--nproc=64','--as=17179869184','--cpu=45','--nofile=128','--fsize=8388608','--core=0',
 '--','/bin/sh','-c','mkdir -p /scratch/home /scratch/tmp /scratch/project; cp -R /source/. /scratch/project; cd /scratch/project; node --test --test-concurrency=1']
 runtime='/run/user/'+str(os.getuid())
 env={'PATH':'/usr/bin:/bin','HOME':str(pathlib.Path.home()),'XDG_RUNTIME_DIR':runtime,'DBUS_SESSION_BUS_ADDRESS':'unix:path='+runtime+'/bus'}
 command=['/usr/bin/systemd-run','--user','--quiet','--wait','--pipe','--collect','--unit=auditctl-tests-'+uuid.uuid4().hex,
 '--property=MemoryMax=1073741824','--property=MemorySwapMax=0','--property=TasksMax=128','--property=CPUQuota=100%',
 '--property=RuntimeMaxSec=60','--property=TimeoutStopSec=5','--property=KillMode=control-group','--',*bwrap]
 result=subprocess.run(command,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=75)
 print(json.dumps({'exit_code':result.returncode,'output':result.stdout[-120000:].decode(errors='replace')}))
`;
const quote = text => `'${text.replaceAll("'", "'\\''")}'`;
const result = JSON.parse(await withSSH(await loadHost(values.host, values['hosts-file']), execute => execute.request('python3 -c ' + quote(script), JSON.stringify(files))));
console.log(result.output);
if (result.exit_code) process.exitCode = 1;
