import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, access, realpath, symlink } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { createHash } from 'node:crypto';
import { saveResults, resultDirectory } from '../src/pipeline.js';
import { resolve, dirname } from 'node:path';

const pack = (name, content) => {
  const data = Buffer.from(content);
  return { name, data: data.toString('base64'), sha256: createHash('sha256').update(data).digest('hex') };
};
const fixture = () => {
  const job = { run_id: 'run-' + '1'.repeat(32), status: 'incomplete' };
  return { job, files: [pack('job.json', JSON.stringify(job)), pack('manifest.json', '{}'), pack('run-metadata.json', '{}'), pack('REPORT.md', '# Incomplete audit')] };
};
test('default result paths use safe project labels and preserve attempt/output isolation', () => {
  const bundle = fixture();
  const setProject = repo => { bundle.files[1] = pack('manifest.json', JSON.stringify({ repo })); };
  setProject('iosxe');
  assert.equal(resultDirectory(bundle), resolve('audit-results', `iosxe-${bundle.job.run_id}`));
  bundle.job.attempt = 2;
  assert.equal(resultDirectory(bundle), resolve('audit-results', `iosxe-${bundle.job.run_id}-attempt-2`));
  for (const name of ['../../escape', '/tmp/project', '..', '', 'x'.repeat(1000)]) {
    setProject(name);
    assert.equal(dirname(resultDirectory(bundle)), resolve('audit-results'));
  }
  bundle.files[1] = pack('manifest.json', '{}');
  assert.equal(resultDirectory(bundle), resolve('audit-results', `project-${bundle.job.run_id}-attempt-2`));
  assert.equal(resultDirectory(bundle, 'custom-results'), resolve('custom-results'));
});
test('downloads accept files over 8 MiB and bundles over 56 MiB', async () => {
  const temp = await realpath(await mkdtemp(join(tmpdir(), 'auditctl-large-results-')));
  try {
    const bundle = fixture();
    const content = Buffer.alloc(9 * 1024 * 1024, 'x');
    bundle.files = bundle.files.filter(file => file.name !== 'REPORT.md');
    for (const name of ['REPORT.md', 'architecture.md', 'FINDINGS-DETAIL.md', 'NEEDS-VALIDATION.md', 'events.jsonl', 'checks.jsonl', 'audit-evidence.json']) {
      bundle.files.push(pack(name, content));
    }
    const output = join(temp, 'results');
    await saveResults(bundle, output);
    assert.equal((await readFile(join(output, 'REPORT.md'))).length, content.length);
  } finally { await rm(temp, { recursive: true, force: true }); }
});
test('results verify checksums, reject traversal and do not overwrite', async () => {
  const temp = await realpath(await mkdtemp(join(tmpdir(), 'auditctl-results-')));
  try {
    const output = join(temp, 'results');
    await saveResults(fixture(), output);
    assert.equal(await readFile(join(output, 'REPORT.md'), 'utf8'), '# Incomplete audit');
    const checkpoint = fixture(); checkpoint.files.push(pack('checkpoint.json', '{"schema_version":1}'));
    await saveResults(checkpoint, join(temp, 'with-checkpoint'));
    assert.equal(JSON.parse(await readFile(join(temp, 'with-checkpoint', 'checkpoint.json'), 'utf8')).schema_version, 1);
    await assert.rejects(saveResults(fixture(), output), /File exists/);
    await symlink(temp, join(temp, 'linked-parent'));
    await assert.rejects(saveResults(fixture(), join(temp, 'linked-parent', 'escape')));
    await assert.rejects(access(join(temp, 'escape')));
    const unsafe = fixture();
    unsafe.files.push(pack('../outside', 'no'));
    await assert.rejects(saveResults(unsafe, join(temp, 'unsafe')), /Unsafe/);
    await assert.rejects(access(join(temp, 'unsafe')));
    const corrupt = fixture(); corrupt.files[0].sha256 = '0'.repeat(64);
    await assert.rejects(saveResults(corrupt, join(temp, 'corrupt')), /checksum/);
  } finally { await rm(temp, { recursive: true, force: true }); }
});
