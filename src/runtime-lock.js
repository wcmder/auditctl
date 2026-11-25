import { readFileSync } from 'node:fs';

export const runtimeLock = JSON.parse(readFileSync(new URL('../runtime-lock.json', import.meta.url), 'utf8'));
for (const key of ['node', 'codex', 'skills_cli']) {
  if (!/^\d+\.\d+\.\d+$/.test(runtimeLock[key])) throw new Error(`Invalid pinned ${key} version`);
}
if (!/^[0-9a-f]{40}$/.test(runtimeLock.skill.commit) || !/^[0-9a-f]{64}$/.test(runtimeLock.skill.sha256)) throw new Error('Invalid skill lock');
