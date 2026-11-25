import { test } from 'node:test';
import assert from 'node:assert/strict';
import { promptKind, hostAnswer } from '../src/ssh-prompt.js';
import { sshArgs } from '../src/ssh.js';

test('host prompts are distinguished from login password prompts', () => {
  assert.equal(promptKind("The authenticity of host cannot be established.\nED25519 key fingerprint is SHA256:example.\nAre you sure you want to continue connecting (yes/no/[fingerprint])? "), 'host');
  assert.equal(promptKind('Are you sure you want to continue connecting (yes/no)? '), 'host');
  assert.equal(promptKind("Please type 'yes', 'no' or the fingerprint: "), 'host');
  assert.equal(promptKind("wder@vm's password: "), 'password');
  assert.equal(promptKind('unknown question'), 'unknown');
});
test('host trust requires explicit yes or fingerprint, defaulting to no', () => {
  for (const answer of ['', 'no', 'y', 'unexpected']) assert.equal(hostAnswer('fingerprint prompt', () => answer), 'no');
  assert.equal(hostAnswer('prompt', () => 'yes'), 'yes');
  assert.equal(hostAnswer('prompt', () => 'SHA256:abcdef123'), 'SHA256:abcdef123');
  assert.equal(hostAnswer('original fingerprint', prompt => { assert.equal(prompt, 'original fingerprint'); return 'no'; }), 'no');
});
test('both auth modes ask in a terminal and reject unknown hosts without a terminal', () => {
  for (const auth_type of ['password', 'ssh-key']) {
    const host = { hostname: 'example.com', username: 'auditor', port: 22, auth_type };
    const interactive = sshArgs(host, { interactive: true });
    assert.ok(interactive.includes('StrictHostKeyChecking=ask'));
    assert.ok(interactive.includes('BatchMode=no'));
    const automated = sshArgs(host, { interactive: false });
    assert.ok(automated.includes('StrictHostKeyChecking=yes'));
    assert.ok(!automated.includes('StrictHostKeyChecking=no'));
    assert.ok(!automated.includes('StrictHostKeyChecking=accept-new'));
  }
});
