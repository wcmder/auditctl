import { test } from 'node:test';
import assert from 'node:assert/strict';
import { run } from '../src/process.js';

test('explicit unlimited capture accepts downloads above the ordinary command output bound', async () => {
  const bytes = 81 * 1024 * 1024;
  const result = await run(process.execPath, ['-e', `process.stdout.write(Buffer.alloc(${bytes}, 'x'))`], { maxOutput: Infinity });
  assert.equal(result.length, bytes);
});

test('subprocess capture preserves UTF-8 split between output chunks', async () => {
  const program = "const b=Buffer.from('🔑');process.stdout.write(b.subarray(0,2));setTimeout(()=>process.stdout.write(b.subarray(2)),20)";
  assert.equal(await run(process.execPath, ['-e', program]), '🔑');
  const error = "const b=Buffer.from('🔑');process.stderr.write(b.subarray(0,2));setTimeout(()=>{process.stderr.write(b.subarray(2));process.exitCode=1},20)";
  await assert.rejects(run(process.execPath, ['-e', error]), /failed \(1\): 🔑/u);
});
