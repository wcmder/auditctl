import { test } from 'node:test';
import { run } from '../src/process.js';

test('workspace and remote worker regression tests', async () => {
  await run('python3', ['-m', 'unittest', 'discover', '-s', 'test', '-p', '*_test.py', '-v']);
});
