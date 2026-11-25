export const bootstrapScript = `set -eu
umask 077
PATH="$HOME/.local/bin:/opt/auditctl/node/bin:$PATH"
export PATH
test "$(uname -s)" = Linux || { echo 'Linux VM required' >&2; exit 1; }
test "$(id -u)" != 0 || { echo 'Use a dedicated unprivileged account' >&2; exit 1; }
command -v node >/dev/null
command -v npm >/dev/null
command -v git >/dev/null
node -e 'const [a,b]=process.versions.node.split(".").map(Number); if(a<22 || (a===22 && b<20)) process.exit(1)'
mkdir -p "$HOME/.local/share/auditctl/runs" "$HOME/.local/share/auditctl/control"
cd "$HOME/.local/share/auditctl/control"
if ! command -v codex >/dev/null 2>&1; then
  npm install --global --prefix "$HOME/.local" @openai/codex
fi
codex --version
npx --yes skills add cloudflare/security-audit-skill --skill security-audit --global --agent codex --yes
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
