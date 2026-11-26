import { runtimeLock } from './runtime-lock.js';

export const bootstrapScript = `set -eu
umask 077
PATH="$HOME/.local/bin:/opt/auditctl/node/bin:$PATH"
export PATH
test "$(uname -s)" = Linux || { echo 'Linux VM required' >&2; exit 1; }
test "$(id -u)" != 0 || { echo 'Use a dedicated unprivileged account' >&2; exit 1; }
command -v node >/dev/null
command -v npm >/dev/null
command -v git >/dev/null
test "$(node --version)" = 'v${runtimeLock.node}' || { echo 'Node.js differs from runtime-lock.json; rerun remote provision.' >&2; exit 1; }
mkdir -p "$HOME/.local/share/auditctl/runs" "$HOME/.local/share/auditctl/control"
cd "$HOME/.local/share/auditctl/control"
if ! command -v codex >/dev/null 2>&1 || [ "$(codex --version)" != 'codex-cli ${runtimeLock.codex}' ]; then
  npm install --global --prefix "$HOME/.local" @openai/codex@${runtimeLock.codex}
fi
codex --version
source_dir="$HOME/.local/share/auditctl/control/security-audit-${runtimeLock.skill.commit}"
if [ ! -d "$source_dir/.git" ]; then
  git clone --no-checkout https://github.com/cloudflare/security-audit-skill.git "$source_dir"
fi
git -C "$source_dir" fetch --depth 1 origin ${runtimeLock.skill.commit}
git -C "$source_dir" checkout --detach ${runtimeLock.skill.commit}
test "$(git -C "$source_dir" rev-parse HEAD)" = '${runtimeLock.skill.commit}'
git -C "$source_dir" diff --quiet HEAD --
npx --yes skills@${runtimeLock.skills_cli} add "$source_dir" --skill security-audit --global --agent codex --yes
python3 - <<'AUDITCTL_VERIFY_SKILL'
import hashlib, pathlib
root = (pathlib.Path.home() / '.agents/skills/security-audit').resolve()
digest = hashlib.sha256()
for path in sorted(root.rglob('*')):
    if path.is_symlink():
        raise SystemExit('Unexpected symlink in installed skill')
    if not path.is_file() or path.name == 'metadata.json':
        continue
    relative = path.relative_to(root).as_posix().encode()
    data = path.read_bytes()
    digest.update(relative + b'\\0' + str(len(data)).encode() + b'\\0' + data)
if digest.hexdigest() != '${runtimeLock.skill.sha256}':
    raise SystemExit('Installed skill does not match runtime-lock.json')
AUDITCTL_VERIFY_SKILL
if codex login status </dev/null; then
  echo 'Codex authentication configured.'
else
  echo 'Codex installed but authentication is required.'
  echo 'Run locally: auditctl remote codex login --host <your-auditor-host-alias>'
fi
echo 'Codex and skill installation finished.'
echo 'Next: auditctl remote doctor --host <your-auditor-host-alias>, then auditctl preview <workspace>.'
`;

export const codexLoginScript = `set -eu
PATH="$HOME/.local/bin:/opt/auditctl/node/bin:$PATH"
export PATH
test "$(id -u)" != 0 || { echo 'Log in as the unprivileged audit account' >&2; exit 1; }
command -v codex >/dev/null || { echo 'Run remote bootstrap first' >&2; exit 1; }
codex login --device-auth </dev/null
`;
