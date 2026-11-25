import { runtimeLock } from './runtime-lock.js';
export const prepareWorkerScript = `set -eu
if [ "$(id -u)" != 0 ]; then set -- sudo -n sh -s; else set -- sh -s; fi
"$@" <<'AUDITCTL_WORKER_SERVICE'
set -eu
test "$(uname -s)" = Linux
test "$(id -u auditor)" != 0
loginctl enable-linger auditor
systemctl start "user@$(id -u auditor).service"
test "$(loginctl show-user auditor --property=Linger --value)" = yes
echo 'Auditor user service manager is persistent across SSH disconnects.'
AUDITCTL_WORKER_SERVICE
`;
// This script runs only through the explicit admin provisioning command.
export function normalizePublicKey(text) {
  const parts = text.trim().split(/\s+/);
  if (parts[0] !== 'ssh-ed25519' || !/^[A-Za-z0-9+/]+={0,2}$/.test(parts[1] ?? '')) {
    throw new Error('Provisioning requires an ssh-ed25519 public key (.pub file)');
  }
  const data = Buffer.from(parts[1], 'base64');
  if (data.length !== 51 || data.readUInt32BE(0) !== 11 || data.subarray(4, 15).toString() !== 'ssh-ed25519' || data.readUInt32BE(15) !== 32) {
    throw new Error('Invalid Ed25519 public key');
  }
  return `ssh-ed25519 ${data.toString('base64')}`;
}

export function provisionScript(publicKey) {
  const payload = Buffer.from(normalizePublicKey(publicKey)).toString('base64');
  // Fixed interpreter command: no user-provided shell fragments are evaluated.
  return `set -eu
if [ "$(id -u)" != 0 ]; then
  set -- sudo -n sh -s
else
  set -- sh -s
fi
"$@" <<'AUDITCTL_PROVISION_ROOT'
set -eu
test "$(uname -s)" = Linux || { echo 'Linux required' >&2; exit 1; }
. /etc/os-release
case "$ID" in ubuntu|debian) ;; *) echo 'Only Ubuntu and Debian are supported' >&2; exit 1;; esac
case "$(uname -m)" in x86_64) arch=x64;; aarch64|arm64) arch=arm64;; *) echo 'Unsupported CPU architecture' >&2; exit 1;; esac
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends ca-certificates curl xz-utils git python3 bubblewrap uidmap util-linux

# Node's official archive includes npm and npx. Verify against its HTTPS checksum list.
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
cd "$work"
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' https://nodejs.org/dist/v${runtimeLock.node}/SHASUMS256.txt -o SHASUMS256.txt
archive=$(awk -v suffix="-linux-$arch.tar.xz" '$2 ~ /^node-v24[.][0-9]+[.][0-9]+-linux-(x64|arm64)[.]tar[.]xz$/ && substr($2,length($2)-length(suffix)+1)==suffix {print $2}' SHASUMS256.txt)
test -n "$archive" && test "$(printf '%s\\n' "$archive" | wc -l)" -eq 1
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' "https://nodejs.org/dist/v${runtimeLock.node}/$archive" -o "$archive"
awk -v file="$archive" '$2==file {print}' SHASUMS256.txt | sha256sum --check --strict -
install -d -m 755 /opt/auditctl
version_dir="/opt/auditctl/\${archive%.tar.xz}"
if [ ! -e "$version_dir" ]; then
  tar -xJf "$archive" --no-same-owner -C /opt/auditctl
fi
test ! -L "$version_dir"
ln -sfnT "$version_dir" /opt/auditctl/node
/opt/auditctl/node/bin/node --version
PATH=/opt/auditctl/node/bin:$PATH /opt/auditctl/node/bin/npm --version

# Refuse surprising existing identities before modifying their SSH configuration.
if ! getent passwd auditor >/dev/null; then
  useradd --create-home --home-dir /home/auditor --shell /bin/bash auditor
fi
python3 - '${payload}' <<'PY'
import base64, os, pwd, stat, sys
account = pwd.getpwnam('auditor')
if account.pw_uid == 0 or account.pw_dir != '/home/auditor':
    raise SystemExit('Existing auditor account has an unexpected UID or home')
key = base64.b64decode(sys.argv[1], validate=True).decode('ascii')
flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
home = os.open('/home/auditor', flags)
if os.fstat(home).st_uid != account.pw_uid:
    raise SystemExit('Auditor home has unexpected ownership')
try:
    os.mkdir('.ssh', mode=0o700, dir_fd=home)
except FileExistsError:
    pass
ssh = os.open('.ssh', flags, dir_fd=home)
if os.fstat(ssh).st_uid not in (0, account.pw_uid):
    raise SystemExit('SSH directory has unexpected ownership')
os.fchown(ssh, account.pw_uid, account.pw_gid)
os.fchmod(ssh, 0o700)
fd = os.open('authorized_keys', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=ssh)
info = os.fstat(fd)
if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 1024 * 1024:
    raise SystemExit('Unsafe authorized_keys file')
with os.fdopen(fd, 'r+', encoding='utf8') as stream:
    contents = stream.read()
    if key not in [line.strip() for line in contents.splitlines()]:
        stream.seek(0, os.SEEK_END)
        stream.write(('\\n' if contents and not contents.endswith('\\n') else '') + key + '\\n')
        stream.flush()
    os.fchown(stream.fileno(), account.pw_uid, account.pw_gid)
    os.fchmod(stream.fileno(), 0o600)
os.close(ssh)
os.close(home)
PY
if id -nG auditor | tr ' ' '\\n' | grep -Eq '^(sudo|wheel|docker|lxd)$'; then
  echo 'Existing auditor belongs to a privileged group; remove that membership before audits' >&2
  exit 1
fi
# Keep the unprivileged user manager available after SSH disconnects.
loginctl enable-linger auditor
systemctl start "user@$(id -u auditor).service"
runuser -u auditor -- env PATH=/opt/auditctl/node/bin:/usr/bin:/bin node --version
if ! runuser -u auditor -- env -i PATH=/usr/bin:/bin timeout 10 bwrap --unshare-all --die-with-parent --ro-bind /usr /usr --ro-bind /bin /bin --ro-bind /lib /lib --ro-bind-try /lib64 /lib64 --proc /proc --dev /dev -- /usr/bin/true; then
  echo 'Sandbox namespace check failed; check kernel/AppArmor policy. No policy was relaxed.' >&2
  exit 1
fi
echo 'Provisioned auditor, SSH public key, Node.js/npm, Git and sandbox tools.'
echo 'Namespace smoke check passed. Run auditctl remote doctor with the auditor host to verify worker controls.'
AUDITCTL_PROVISION_ROOT
`;
}
