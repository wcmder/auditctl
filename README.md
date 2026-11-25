# auditctl

Run source security audits on a remote Linux VM: select a local workspace, upload a hashed snapshot, run Codex through a restricted worker, and download validated reports. JSON host mappings and macOS Keychain hold connection settings and credentials. The Node.js CLI uses standard-library Python workers and a small Swift Keychain helper.

## Install the command

From the project directory, run once:

```bash
npm link --ignore-scripts --no-audit --no-fund
auditctl --help
```

This links `auditctl` into your npm command directory. That directory must be on your `PATH`. Node.js runs automatically when you invoke `auditctl`; no build step or npm runtime dependencies are needed. Python 3 and Git must also be available locally. The link points to this checkout, so source changes take effect immediately. Run `npm unlink --global auditctl` to remove it.

## Requirements

Local: Node.js 22+, Python 3, Git, macOS with Swift command-line tools, OpenSSH, and an unlocked Keychain. Password authentication and unencrypted SSH private keys are supported. Linux and Windows keyring backends and keyboard-interactive/MFA login are not implemented.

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

## Run an audit

### Check the worker

```bash
auditctl remote doctor --host audit-vm
```

This runs a bounded sandbox probe, checks Codex authentication, verifies the native tool restrictions and installed skill validators, and makes no model request. A failed isolation check blocks the audit rather than falling back to unrestricted execution.

### Preview the workspace

```bash
auditctl preview /path/to/project
auditctl preview /path/to/project --details
auditctl preview /path/to/project --json
```

The preview shows a file-count and size summary by default. Add `--details` to list selected file paths, or `--json` for the full manifest. Nothing is uploaded. It includes current working-tree contents, uncommitted changes, and untracked files. Git applies the root `.gitignore` and nested `.gitignore` files throughout the workspace, preserving each file’s directory scope, precedence, anchored patterns, and `!` negations. Files matching the final ignore rules are excluded even if tracked. Git’s rule that a child cannot be re-included while its parent directory remains ignored also applies. Preview and upload share exactly the same selection code. Non-Git directories are supported using an isolated temporary Git index and their `.gitignore` files.

Built-in exclusions cover `.git/`, `.auditctl/`, `.aws/`, `.ssh/`, `.codex/`, `.agents/`, `node_modules/`, `__pycache__/`, `audit-results/`, the selected hosts configuration, private key formats, and `.env` files except `.env.example`, `.env.sample`, and `.env.template`. These checks do not guarantee that all secrets are excluded; review the selected paths and keep project ignore rules current. Submodules, symlinks, hard links, and special files are rejected. Limits are 4 MiB per source file, 64 MiB total by default, and 10,000 files. For a larger workspace, pass `--max-workspace-mib 128` to both `preview` and `run`; the worker enforces a hard ceiling of 128 MiB. Source file and file-count limits remain unchanged. Narrow the workspace if it exceeds these limits.

### Upload and run

Start with a bounded quick profile:

```bash
auditctl run /path/to/project --host audit-vm --profile quick --timeout 1800
```

`--timeout` is the maximum coordinator execution time in seconds, between 60 and 14400; the default is 1800 (30 minutes). It is not a dollar or token budget. `--model MODEL` selects a Codex model; otherwise Codex chooses its default. Audits make model requests using the VM's authenticated account, and source contents read by the agent are sent to its model provider.

The CLI creates one in-memory snapshot, hashes every file, uploads it over SSH into a fresh run directory, and verifies it on the VM. Local edits after snapshot creation do not change that upload. The trusted worker is uploaded automatically; you do not need to rerun provisioning or bootstrap after updating this checkout.

The command prints the run ID, polls status, then downloads results to `./audit-results/<run-id>/`. A completed job has passed the skill's findings and coverage validators and source integrity checks. Schema validity does not independently prove a finding is correct; review the report and evidence.

### Choose an audit profile

`--profile` selects the Cloudflare skill's coverage and verification workflow. The worker passes the profile to the coordinator; it does not change the model, upload exclusions, sandbox permissions, or execution limits.

| Profile | Coverage and search | Independent verification | Use when |
| --- | --- | --- | --- |
| `quick` | Broader coverage units, exactly one hunter wave, then one final coverage review. No follow-up hunting wave. New work identified by that review is recorded as deferred. | One fresh verifier per candidate handles candidate validation and final record verification. | You want an initial pass, feedback on a small workspace, or a shorter audit with explicitly partial coverage. |
| `standard` | The default workflow: plan coverage, investigate candidates, and use coverage critics and follow-up hunting waves to address gaps. A distinct final coverage review checks remaining gaps. | Candidate validation and final record verification use separate fresh agents. | You want a normal audit with more opportunity to investigate gaps than a quick pass. |
| `deep` | Split coverage more finely by subsystem and lifecycle mode. Repeat critic and hunting waves toward a clean coverage review. The skill also calls for an independent second pass on compatible prior covered units when prior evidence is available. | Separate fresh agents validate candidates and verify final records, with the additional coverage review described above. | The workspace is large or high stakes and you can allow more model work and execution time. |

A hunter investigates a planned source boundary or attack class. A coverage critic checks what the audit missed or investigated inadequately. A fresh verifier starts a separate agent process to challenge the candidate or final record, rather than reusing the hunter's session.

All profiles require source-grounded evidence, independent verification, and valid structured reports. `quick` reduces breadth and repeated review; it does not lower the evidence standard for a confirmed finding. Blocked source-grounded hypotheses remain `needs_validation` without severity. Deferred and out-of-scope work must remain visible in the coverage ledger. A quick report must present itself as partial coverage; a completed run never guarantees that no vulnerabilities remain.

```bash
# Initial pass with partial coverage.
auditctl run /path/to/project --host audit-vm --profile quick

# Normal audit; equivalent to omitting --profile.
auditctl run /path/to/project --host audit-vm --profile standard

# More detailed audit with a longer wall-clock allowance.
auditctl run /path/to/project --host audit-vm --profile deep --timeout 7200
```

Actual duration and model usage depend on workspace size, candidate findings, and required verification; there is no fixed cost or duration multiplier between profiles. Selecting `deep` does not automatically extend the timeout. Any profile may finish incomplete if time, worker capacity, model access, or validation requirements prevent completion. The current worker permits up to 64 delegated agents and bounds each delegated session to at most 600 seconds or the remaining run time, whichever is shorter.

Each run currently starts without prior-run ledgers. Running `quick` and then `standard` or `deep` starts a new snapshot and audit; the worker does not automatically merge or reuse the previous run's coverage. The prior-evidence behavior described by the skill becomes applicable only when that evidence is supplied through a future reconciliation feature.

### Detached runs and results

To return immediately after starting the job:

```bash
auditctl run /path/to/project --host audit-vm --profile quick --detach
```

The VM worker runs independently of SSH. If polling is interrupted or the connection drops, reconnect using its printed run ID:

```bash
auditctl status <run-id> --host audit-vm
auditctl logs <run-id> --host audit-vm
auditctl fetch <run-id> --host audit-vm
```

Logs are available after the Codex session finishes; use status while it is running. `fetch --output /absolute/path/to/new-results` selects another destination. Downloads verify hashes, reject symlinked directories and unexpected filenames, and refuse to overwrite an existing directory.

To cancel a running job:

```bash
auditctl cancel <run-id> --host audit-vm
```

A newly queued job may need to reach running state before it can be cancelled. An uploaded job that has not started can also be cancelled. Failed checks, model timeouts, invalid reports, and cancellations produce an explicit incomplete report. The foreground `run` command exits with status 2 for an incomplete or cancelled result. No missing report is treated as a clean audit.

### Worker isolation

Codex's native shell, user configuration, hooks, plugins, apps, and native subagent execution are disabled for audit runs. The worker checks the runtime's tool inventory before making a model request. The coordinator uses a trusted MCP bridge for source reads, skill reads, report writes, and delegation. Each delegated agent is a fresh Codex process with read/check capabilities; only the coordinator can write shared reports or delegate further.

Target code runs only through `sandbox_exec`, in a fresh Bubblewrap namespace: external networking is disabled, source and toolchain are read-only, credentials and the host home are absent, and environment variables come from an explicit allowlist. Each check gets a disposable 64 MiB scratch filesystem, a 30-second wall limit, 20 CPU seconds, 768 MiB address space per process, at most 64 processes for the user, 64 file descriptors, and 8 MiB per file. Only bounded stdout evidence is retained; scratch files are discarded. Checks that cannot fit these controls must remain `needs_validation`.

The VM controller needs model network access; target check processes do not receive that access or the controller's credentials. Source is never run during local snapshot creation or upload. Target tests cannot download dependencies. The supported toolchain is what provisioning installed; tests requiring other runtimes may need validation rather than execution.

Remote files live under `~/.local/share/auditctl/runs/<run-id>/`, with separate source, controller state, reports, and logs. Retained remote runs are not automatically deleted. Each run starts without prior-run ledgers; automatic cross-run reconciliation is not implemented.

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

Provisioning performs a bounded unprivileged Bubblewrap namespace smoke check. It fails if namespace policy blocks it; it does not disable AppArmor, enable privileged groups, or grant auditor sudo. The run worker enforces the sandbox policy and repeats its health checks before executing target checks. Existing sudoers rules must be reviewed separately. No SSH daemon configuration is changed.

## Bootstrap behavior

Bootstrap checks Linux, non-root execution, and prerequisites; creates private per-user directories under `~/.local/share/auditctl`; installs missing Codex through npm with the user-owned prefix `~/.local`; installs the skill globally for Codex; and checks login status. Existing Codex installations are reused. It uses upstream latest releases when installing, so rerunning can refresh the skill; revision locking remains future work. Bootstrap does not use sudo, upload a workspace, run an audit, or make a model request.

## Development checks

```bash
npm test
```

## Model service failures

If Codex exits with a model error, the worker records its message in job status and the incomplete report. A cybersecurity policy block is classified as `model_policy_block`. The worker does not retry the request automatically or change the prompt to bypass the block.

If the provider reports that content was flagged for possible cybersecurity risk, follow the access instructions in its error. OpenAI's error may direct authorized security work to [organization status and access](https://platform.openai.com/settings/organization/status-and-access). Access approval and model policy are controlled by the provider; a successful VM login or sandbox check does not grant that access. After access is resolved, start a new run. Existing incomplete reports remain incomplete.

For older runs that only report an exit code, inspect the downloaded `events.jsonl` for `error` or `turn.failed` events. Logs may include source excerpts, so review them locally rather than sharing the complete file.

## Current scope

The pipeline supports Codex on a provisioned Ubuntu/Debian VM and local macOS Keychain credentials. Other model runtimes, automatic VM creation, live log streaming, automatic remote retention cleanup, and prior-run reconciliation are not implemented. Full audits require a compatible Codex CLI; unsupported runtime flags or native tools stop the run with an explicit blocker.
