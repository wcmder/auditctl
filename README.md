# auditctl

Local JSON host mappings, macOS Keychain credentials, and SSH bootstrap for a remote security-audit VM. Dependency-free Node.js CLI with a small Swift Security framework helper.

## Install the command

From the project directory, run once:

```bash
npm link --ignore-scripts --no-audit --no-fund
auditctl --help
```

This links `auditctl` into your npm command directory. That directory must be on your `PATH`. Node.js runs automatically when you invoke `auditctl`; no build step or runtime dependencies are needed. The link points to this checkout, so source changes take effect immediately. Run `npm unlink --global auditctl` to remove it.

## Requirements

Local: Node.js 22+, macOS with Swift command-line tools, OpenSSH, and an unlocked Keychain. Password authentication and unencrypted SSH private keys are supported. Linux and Windows keyring backends and keyboard-interactive/MFA login are not implemented.

Remote: Ubuntu/Debian on x86_64 or ARM64, SSH access through an existing administrator, and outbound access for package and skill downloads. Provisioning requires root or sudo privileges. For a password-based admin login, auditctl also supplies the Keychain login password to sudo through stdin; the sudo password must match the login password. SSH-key admin logins require passwordless sudo. Provisioning installs Node.js/npm, Git, and sandbox tools and creates the non-root auditor account.

## Start

Run these steps in order from the project directory.

### 1. Local auditor SSH key

Generate a dedicated Ed25519 key pair only if it does not already exist:

```bash
mkdir -p .auditctl/keys
chmod 700 .auditctl .auditctl/keys
ssh-keygen -t ed25519 -N '' -C 'auditctl auditor' -f .auditctl/keys/auditor
chmod 600 .auditctl/keys/auditor
```

Skip generation if you already have these files; never overwrite an existing key. The entire `.auditctl/` directory is ignored by Git. The private key is `.auditctl/keys/auditor`; its public key is `.auditctl/keys/auditor.pub`. The key has no passphrase because encrypted private keys are not supported yet.

### 2. Configure hosts

If you do not already have `hosts.json`, copy the example:

```bash
cp -n hosts.example.json hosts.json
```

Edit both entries to point to your VM. The administrator logs in as `wder` using its password; the audit account logs in as `auditor` using the SSH key generated above:

```json
{
  "hosts": {
    "audit-admin": {
      "hostname": "192.168.80.131",
      "username": "wder",
      "port": 22,
      "keyring_service": "auditctl",
      "auth_type": "password"
    },
    "audit-vm": {
      "hostname": "192.168.80.131",
      "username": "auditor",
      "port": 22,
      "keyring_service": "auditctl",
      "auth_type": "ssh-key"
    }
  }
}
```

By default, auditctl reads `hosts.json` from the current directory. Use `--hosts-file /path/to/hosts.json` to select another file. The local `hosts.json` is ignored by Git; `hosts.example.json` is the shareable template.

### 3. Save the admin password and check its login

```bash
auditctl credentials set --host audit-admin
auditctl remote check --host audit-admin
```

The first command prompts without displaying the password and stores it in your local Keychain. The second retrieves it automatically and connects as `wder`. SSH password authentication must be enabled on the VM.

On the first connection from a terminal, OpenSSH displays the VM's host fingerprint and asks whether to trust it. Enter `yes` to save it in known_hosts, or `no` to cancel. Compare the fingerprint with the VM console when verifying its identity. Changed host keys are rejected. Unknown keys are also rejected without an interactive terminal.

### 4. Provision the VM and authorize the auditor public key

Preview the provisioning script, then run it:

```bash
auditctl remote provision --host audit-admin --public-key-file .auditctl/keys/auditor.pub --dry-run
auditctl remote provision --host audit-admin --public-key-file .auditctl/keys/auditor.pub
```

This connects as the administrator, uses root or sudo, creates `auditor`, copies the public key into its authorized_keys, and installs the VM prerequisites. For password authentication, the saved admin password also authenticates sudo without an extra prompt. It travels only over stdin, never in command arguments or files. SSH-key admins still need passwordless sudo. The private key stays on your Mac. Wait for provisioning to finish successfully before testing the auditor login.

### 5. Save the auditor private key and check its login

```bash
auditctl credentials set --host audit-vm --key-file .auditctl/keys/auditor
auditctl remote check --host audit-vm
```

The first command imports the private key into your local Keychain; it does not delete the key file. The second connects as `auditor` and should print `Linux` and `auditor`.

### 6. Install Codex and the audit skill as auditor

```bash
auditctl remote bootstrap --host audit-vm --dry-run
auditctl remote bootstrap --host audit-vm
```

Bootstrap installs Codex under `~/.local` if it is missing, installs the Cloudflare security-audit skill, and checks Codex login status. It does not run an audit. Model authentication is separate from the SSH credentials.

### 7. Authenticate Codex

If bootstrap reports that authentication is required:

```bash
auditctl remote codex login --host audit-vm
```

This runs `codex login --device-auth` as the auditor account. Open the displayed URL in your local browser and complete the device-code login. Device-code login must be enabled for your account or workspace. If unavailable, configure a supported alternative from the [Codex authentication documentation](https://developers.openai.com/codex/auth/). Credentials are stored by Codex on the VM, separately from your local SSH Keychain entries. Rerun bootstrap to check authentication afterward.

## Credential storage

Credentials use `keyring_service` as the Keychain service and the SSH `username` as the account, equivalent to `keyring.get_password(keyring_service, username)` in Python. The account cannot be overridden. Set the service to reuse an existing entry for that username. Administrator and auditor credentials use separate service/account pairs.

Passwords pass through a hidden prompt and a private, single-use ASKPASS socket; private keys pass to an isolated, short-lived SSH agent through stdin. Secrets are not written to command arguments, environment variables, or temporary files. Keychain may prompt for access. The private key file you generated remains local until you remove it yourself.

Older configurations must remove `keyring_username` and replace the `auth` object with `auth_type`. Credentials stored under a different account name must be saved again for the SSH username.

To remove the auditor credential from Keychain:

```bash
auditctl credentials delete --host audit-vm
```

## Provisioning behavior

The provisioner preserves existing authorized keys, enforces SSH file permissions, and installs Git, Python, Bubblewrap, uidmap, util-linux, and download prerequisites using apt. Node.js 24, including npm/npx, comes from the official HTTPS distribution with SHA-256 verification. It is installed under `/opt/auditctl`; bootstrap adds it to PATH without replacing the system Node installation. Node's channel is currently floating, so reruns can upgrade it.

Provisioning performs a bounded unprivileged Bubblewrap namespace smoke check. It fails if namespace policy blocks it; it does not disable AppArmor, enable privileged groups, or grant auditor sudo. Installing tools and passing this check does not implement the full audit sandbox policy. Existing sudoers rules must be reviewed separately. No SSH daemon configuration is changed.

## Bootstrap behavior

Bootstrap checks Linux, non-root execution, and prerequisites; creates private per-user directories under `~/.local/share/auditctl`; installs missing Codex through npm with the user-owned prefix `~/.local`; installs the skill globally for Codex; and checks login status. Existing Codex installations are reused. It uses upstream latest releases when installing, so rerunning can refresh the skill; revision locking remains future work. Bootstrap does not use sudo, upload a workspace, run an audit, or make a model request.

## Development checks

```bash
npm test
```

## Remaining audit pipeline

Workspace selection using Git ignore rules, immutable snapshots, upload, sandbox enforcement, agent execution, durable jobs, report validation and result download are not implemented yet. Bootstrap success means the skill was installed, not that an audit worker or sandbox is ready. Agent model credentials are separate from local SSH credentials.
