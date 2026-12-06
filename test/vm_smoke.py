"""Explicit VM integration test. Uses fixed fixtures, never a model or target code."""
import base64
import hashlib
import json
from pathlib import Path
import shutil
import tempfile
import time
import uuid


def run_vm_smoke(worker, lock):
    base = Path.home() / '.local/share/auditctl'
    base.mkdir(parents=True, exist_ok=True)
    temporary = Path(tempfile.mkdtemp(prefix='integration-', dir=base))
    worker.ROOT = temporary
    units = []
    original_worker = worker.CODE

    def fixture(script, **resources):
        run_id = 'run-' + uuid.uuid4().hex
        data = b'trusted transport fixture\n'
        files = [{'path': 'fixture.txt', 'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()}]
        request = {'run_id': run_id, 'runtime_lock': lock, 'timeout_seconds': 60, **resources,
                   'snapshot': {'manifest': {'files': files, 'total_bytes': len(data), 'snapshot_sha256': worker.record_hash(files)},
                                'files': [{'path': 'fixture.txt', 'data': base64.b64encode(data).decode()}]}}
        worker.CODE = original_worker
        worker.upload(request)
        path = worker.run_path(run_id)
        runner = path / 'control' / 'trusted-fixture.py'
        runner.write_text('import sys\nif sys.argv[1] == "--cleanup":\n exec(' + repr(original_worker)
                          + ')\nelse:\n' + ''.join(' ' + line + '\n' for line in script.splitlines()))
        worker.update(path, worker=str(runner))
        units.append(worker.unit_name(path))
        return path

    try:
        continuation_script = '''import pathlib,sys,json
ns={'__name__':'trusted_fixture'}
exec(''' + repr(original_worker) + ''',ns)
p=pathlib.Path(sys.argv[2]);ns['ROOT']=p.parent.parent
original=ns['bounded_process'];passes=[]
def fixed_process(command,**kwargs):
 if command[-2:]==['login','status']:return {'exit_code':0,'output':'fixed login','blocker':None}
 if '--output-last-message' in command:
  pathlib.Path(command[command.index('--output-last-message')+1]).write_text('AUDITCTL_AUTH_OK')
  return {'exit_code':0,'output':'','blocker':None}
 if 'exec' not in command:return original(command,**kwargs)
 passes.append(kwargs['seconds']);stage=len(passes)
 for name in ns['REPORTS']:ns['atomic_bytes'](p/'reports'/name,b'fixed fixture')
 ns['atomic_json'](p/'reports'/'findings.json',[])
 ns['atomic_json'](p/'reports'/'run-metadata.json',{'run_status':'complete' if stage==3 else 'incomplete','incomplete_reason':'critic found local paths'})
 ns['atomic_json'](p/'reports'/'coverage-ledger.json',[{'coverage_id':'a','status':'covered' if stage>=2 else 'deferred','starting_paths':['fixture.txt']},{'coverage_id':'b','status':'covered' if stage>=3 else 'deferred','starting_paths':['fixture.txt']}])
 return {'exit_code':0,'output':'{"type":"turn.completed"}\\n','blocker':None}
ns['bounded_process']=fixed_process;ns['runtime_check']=lambda path: {}
ns['validate_reports']=lambda path:{'valid':not ns['pending_coverage'](path),'errors':[]}
ns['audit_job'](p)
assert ns['state'](p)['status']=='completed',ns['state'](p)
assert ns['state'](p)['auth_preflight']['status']=='passed',ns['state'](p)
assert len(passes)==3 and passes[-1]<=passes[0],passes
assert 'confirmed: 0' in (p/'reports'/'REPORT.md').read_text()
assert 'fixed fixture' not in (p/'reports'/'REPORT.md').read_text()
(p/'continuation-result.json').write_text(json.dumps({'passes':len(passes),'model_requests':0}))
'''
        continuation = fixture(continuation_script)
        worker.rpc({'action': 'start', 'run_id': continuation.name})
        deadline = time.monotonic() + 20
        while not worker.state(continuation).get('cleanup', {}).get('completed_at') and time.monotonic() < deadline:
            time.sleep(0.1)
        assert worker.state(continuation).get('cleanup', {}).get('completed_at'),worker.state(continuation)
        assert json.loads((continuation/'continuation-result.json').read_text())['passes']==3

        final_cancel_script = '''import pathlib,sys
ns={'__name__':'trusted_fixture'}
exec(''' + repr(original_worker) + ''',ns)
p=pathlib.Path(sys.argv[2]);ns['ROOT']=p.parent.parent
original=ns['bounded_process']
def fixed_process(command,**kwargs):
 if 'exec' in command:return {'exit_code':0,'output':'','blocker':None}
 return original(command,**kwargs)
def final_validation(path):
 ns['update'](path,status='cancelling',cancel_requested=True)
 return {'valid':True,'errors':[]}
ns['bounded_process']=fixed_process;ns['runtime_check']=lambda path:{}
ns['authentication_preflight']=lambda path:{'status':'passed','fixture':True}
ns['validate_reports']=final_validation
ns['audit_job'](p)
assert ns['state'](p)['status']=='cancelled',ns['state'](p)
'''
        final_cancel = fixture(final_cancel_script)
        worker.rpc({'action': 'start', 'run_id': final_cancel.name})
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            if (final_cancel / 'checkpoint.json').exists() and json.loads((final_cancel / 'checkpoint.json').read_text()).get('sealed'):
                break
            time.sleep(0.1)
        assert worker.state(final_cancel)['status'] == 'cancelled', worker.state(final_cancel)
        assert json.loads((final_cancel / 'checkpoint.json').read_text())['sealed']
        assert (final_cancel / 'source').is_dir() and (final_cancel / 'control').is_dir()
        assert not worker.state(final_cancel).get('cleanup')

        fork_probe = '''import os,signal,time,json
fds=[os.open('/dev/null',os.O_RDONLY) for _ in range(90)]
for fd in fds: os.close(fd)
with open('/scratch/large-fixture','wb') as stream: stream.truncate(9*1024*1024)
assert os.stat('/scratch/large-fixture').st_size==9*1024*1024
children=[];blocked=False
try:
 for index in range(70):
  try: pid=os.fork()
  except BlockingIOError: blocked=True;break
  if pid==0: time.sleep(5);os._exit(0)
  children.append(pid)
 assert blocked and len(children)<64, (blocked,len(children))
 print(json.dumps({'process_limit_enforced':True,'children_started':len(children)}))
finally:
 for pid in children:
  try: os.kill(pid,signal.SIGKILL)
  except ProcessLookupError: pass
 for pid in children: os.waitpid(pid,0)
'''
        sandbox_script = '''import pathlib,sys,threading,shlex,json
ns={'__name__':'trusted_fixture'}
exec(''' + repr(original_worker) + ''',ns)
p=pathlib.Path(sys.argv[2]);ns['ensure_job_limits'](p)
stop=threading.Event();threads=[threading.Thread(target=stop.wait) for _ in range(70)]
for t in threads:t.start()
try:
 ns['update'](p,sandbox_cpu_seconds=2,sandbox_wall_seconds=4)
 cpu=ns['sandbox_check'](p,'python3 -I -S -c '+shlex.quote('import resource; assert resource.getrlimit(resource.RLIMIT_CPU)==(2,2); print("CPU_LIMIT_OK",flush=True); exec("while True: pass")'))
 assert cpu['exit_code'] in (-9,137) and 'CPU_LIMIT_OK' in cpu['output'],cpu
 ns['update'](p,sandbox_cpu_seconds=120,sandbox_wall_seconds=1)
 wall=ns['sandbox_check'](p,'python3 -I -S -c '+shlex.quote('import time; time.sleep(3)'))
 assert wall['exit_code']==124,wall
 ns['update'](p,sandbox_cpu_seconds=120,sandbox_wall_seconds=180)
 command='python3 -I -S -c '+shlex.quote(''' + repr(fork_probe) + ''')
 old=ns['sandbox_command'](p/'source',command);old.remove('--nproc=64');old.insert(old.index('--'),'--nproc=64')
 before=ns['bounded_process'](old,env={},seconds=10)
 assert before['exit_code'] and 'namespace failed' in before['output'],before
 after=ns['sandbox_check'](p,command)
 assert after['exit_code']==0 and not after['blocker'],after
 (p/'sandbox-load.json').write_text(json.dumps({'before':before,'after':after,'cpu_limit':cpu,'wall_limit':wall}))
 ns['update'](p,status='completed')
finally:
 stop.set()
 for t in threads:t.join()
'''
        sandbox_load = fixture(sandbox_script)
        worker.rpc({'action': 'start', 'run_id': sandbox_load.name})
        deadline = time.monotonic() + 20
        while not worker.state(sandbox_load).get('cleanup', {}).get('completed_at') and time.monotonic() < deadline:
            time.sleep(0.1)
        assert worker.state(sandbox_load).get('cleanup', {}).get('completed_at'), worker.state(sandbox_load)
        assert json.loads((sandbox_load / 'sandbox-load.json').read_text())['after']['exit_code'] == 0

        # Exercise real delegation processes with a fixed fake model response.
        delegate_runner = '''import pathlib,sys,time,json
ns={'__name__':'trusted_fixture'}
exec(''' + repr(original_worker) + ''',ns)
def fake_codex(command, **kwargs):
 reply=pathlib.Path(command[command.index('--output-last-message')+1])
 start=time.monotonic();time.sleep(0.5)
 reply.write_text(json.dumps({'start':start,'end':time.monotonic()}))
 return {'exit_code':0,'output':'','blocker':None}
if sys.argv[1]=='--delegate': ns['bounded_process']=fake_codex
ns['main']()
'''
        parallel_script = '''import pathlib,sys,json
ns={'__name__':'trusted_fixture'}
exec(''' + repr(original_worker) + ''',ns)
p=pathlib.Path(sys.argv[2]); ns['ensure_job_limits'](p)
runner=p/'control'/'fixed-delegate.py'; runner.write_text(''' + repr(delegate_runner) + ''')
ns['update'](p,worker=str(runner))
results=ns['delegate_batch'](p,{'tasks':[{'purpose':'recon','task':'fixed integration fixture'}]*4})['results']
intervals=[json.loads(r['response']) for r in results]
assert max(r['start'] for r in intervals)<min(r['end'] for r in intervals), intervals
ns['delegate_batch'](p,{'tasks':[{'purpose':'recon','task':'second fixed fixture wave'}]*4})
assert len(ns['assignments'](p))==8
try:ns['delegate_agent'](p,{'purpose':'hunter','task':'must not start a ninth assignment'})
except ValueError as error:assert '8 delegated agents' in str(error),error
else:raise AssertionError('assignment budget was not enforced')
(p/'parallel-result.json').write_text(json.dumps({'agents':len(results),'max_agents':ns['state'](p)['max_agents'],'kernel':ns['cgroup_values']()}))
ns['update'](p,status='completed')
'''
        parallel = fixture(parallel_script, max_agents=8)
        worker.rpc({'action': 'start', 'run_id': parallel.name})
        deadline = time.monotonic() + 15
        while not worker.state(parallel).get('cleanup', {}).get('completed_at') and time.monotonic() < deadline:
            time.sleep(0.1)
        assert worker.state(parallel).get('cleanup', {}).get('completed_at'), worker.state(parallel)
        parallel_result = json.loads((parallel / 'parallel-result.json').read_text())
        assert parallel_result['agents'] == 4
        assert parallel_result['max_agents'] == 8
        worker.check_cgroup_values(parallel_result['kernel'])

        completed = fixture('''import json,os,pathlib,sys
p=pathlib.Path(sys.argv[2])
value=json.loads((p/'job.json').read_text()); value['status']='completed'
(p/'fixture-state.tmp').write_text(json.dumps(value)); os.replace(p/'fixture-state.tmp',p/'job.json')
''')
        worker.rpc({'action': 'start', 'run_id': completed.name})
        deadline = time.monotonic() + 10
        while not worker.state(completed).get('cleanup', {}).get('completed_at') and time.monotonic() < deadline:
            time.sleep(0.1)
        assert worker.state(completed).get('cleanup', {}).get('completed_at'), worker.state(completed)
        assert not (completed / 'source').exists() and not (completed / 'control').exists()

        sleeper = '''import fcntl,json,os,pathlib,sys,time
p=pathlib.Path(sys.argv[2])
with open(p/'.state.lock','a') as guard:
 fcntl.flock(guard,fcntl.LOCK_EX)
 value=json.loads((p/'job.json').read_text())
 value.update(status='running',pid=os.getpid())
 (p/'fixture-state.tmp').write_text(json.dumps(value));os.replace(p/'fixture-state.tmp',p/'job.json')
group=next(x.split(':',2)[2] for x in pathlib.Path('/proc/self/cgroup').read_text().splitlines() if x.startswith('0::'))
root=pathlib.Path('/sys/fs/cgroup')/group.lstrip('/')
(p/'kernel.json').write_text(json.dumps({name:(root/name).read_text().strip() for name in ('memory.max','memory.swap.max','pids.max','cpu.max')}))
time.sleep(90)
'''
        running = fixture(sleeper, memory_mib=2048, max_concurrent_agents=2, cpu_percent=200)
        worker.rpc({'action': 'start', 'run_id': running.name})
        deadline = time.monotonic() + 10
        while not (running / 'kernel.json').exists() and time.monotonic() < deadline:
            time.sleep(0.1)
        kernel = json.loads((running / 'kernel.json').read_text())
        worker.check_cgroup_values(kernel, 2 * 1024 ** 3, cpu_percent=200)
        quota, period = map(int, kernel['cpu.max'].split())
        assert quota == 2 * period, kernel
        assert worker.rpc({'action': 'cancel', 'run_id': running.name})['status'] == 'cancelled'
        assert worker.rpc({'action': 'fetch', 'run_id': running.name})['files']
        assert (running / 'source').exists() and (running / 'control').exists()
        assert json.loads((running / 'checkpoint.json').read_text())['sealed']
        assert worker.service_state(worker.unit_name(running)).get('ActiveState') not in ('active', 'activating')

        queued = fixture('import time\ntime.sleep(90)\n')
        assert worker.rpc({'action': 'start', 'run_id': queued.name})['status'] == 'queued'
        assert worker.rpc({'action': 'cancel', 'run_id': queued.name})['status'] == 'cancelled'
        assert (queued / 'source').exists() and (queued / 'control').exists()

        failed = fixture("raise RuntimeError('trusted startup failure fixture')\n")
        worker.rpc({'action': 'start', 'run_id': failed.name})
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            status = worker.rpc({'action': 'status', 'run_id': failed.name})
            if status['status'] == 'incomplete':
                break
            time.sleep(0.1)
        assert status['status'] == 'incomplete', status
        assert 'Worker service exited' in status['reason']
        deadline = time.monotonic() + 10
        while not (failed / 'checkpoint.json').exists() and time.monotonic() < deadline:
            time.sleep(0.1)
        assert (failed / 'source').exists() and (failed / 'control').exists()
        resumed = worker.rpc({'action': 'resume', 'run_id': failed.name, 'runtime_lock': lock, 'timeout_seconds': 90})
        assert resumed['attempt'] == 1
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            resumed = worker.rpc({'action': 'status', 'run_id': failed.name})
            if resumed['status'] == 'incomplete' and json.loads((failed / 'checkpoint.json').read_text()).get('attempt') == 1:
                break
            time.sleep(0.1)
        assert resumed['status'] == 'incomplete' and resumed['attempt'] == 1, resumed
        assert (failed / 'attempts' / 'attempt-0' / 'checkpoint.json').exists()
        assert worker.verify_source(failed)
        return {'aggregate_limits': parallel_result['kernel'], 'custom_memory_bytes': int(kernel['memory.max']), 'custom_cpu_percent': 200,
                'parallel_agents': parallel_result['agents'], 'total_agent_budget_enforced': 'passed', 'running_cancel': 'passed', 'queued_cancel': 'passed',
                'failed_service_recovery': 'passed', 'fetch_incomplete': 'passed', 'failure_retention': 'passed',
                'checkpoint_resume': 'passed', 'normal_exit_cleanup': 'passed', 'final_validation_cancel_retention': 'passed',
                'sandbox_under_controller_load': 'passed', 'sandbox_process_limit': 'passed',
                'sandbox_large_file_and_descriptors': 'passed', 'sandbox_configured_time_limits': 'passed', 'worker_coverage_continuation': 'passed', 'model_requests': 0}
    finally:
        for unit in units:
            worker.bounded_process(['/usr/bin/systemctl', '--user', 'stop', unit], env=worker.systemd_env(), seconds=20)
            worker.bounded_process(['/usr/bin/systemctl', '--user', 'reset-failed', unit], env=worker.systemd_env(), seconds=10)
        shutil.rmtree(temporary)
