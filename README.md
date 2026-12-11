# auditctl

auditctl runs AI-assisted source security audits on a remote Linux VM. The current CLI runs on a macOS client, using Keychain for credentials. It snapshots a local workspace, uploads it over SSH, coordinates independent agents to investigate the code, and downloads findings, coverage records, and reports after worker validation.

The audit methodology, report schemas, and findings/coverage validators come from **[Cloudflare's security-audit-skill](https://github.com/cloudflare/security-audit-skill)**. auditctl provides the agent runtime integration, restricted tools, execution isolation, evidence tracking, and job lifecycle. Choose the default **Codex backend** or a **private OpenAI-compatible HTTPS gateway** with a model that supports native function calls.

## Capabilities

- **Audit depth:** `quick`, `standard`, and `deep` profiles apply the skill's workflow for reconnaissance, investigation, coverage criticism, and independent finding verification.
- **Independent agents:** A coordinator delegates focused assignments with configurable concurrency, total assignment budgets, and per-agent timeouts. Both backends read the same installed skill through restricted worker tools.
- **Controlled source transfer:** Preview selected files before upload. Git ignore rules, explicit exclusions, and credential-file exclusions shape a hashed snapshot that stays fixed for the run.
- **Isolated execution:** Audits run under an unprivileged VM account in persistent systemd services. Shared memory, CPU, and time limits cover the job; target checks run in disposable Bubblewrap sandboxes with networking disabled.
- **Evidence and reports:** Track source reads, assignments, sandbox checks, coverage, and verification decisions. Completion requires schema, source-consistency, coverage, and evidence checks. Download structured JSON findings and Markdown reports with confirmed, needs-validation, and rejected records.
- **Job control and recovery:** Monitor progress, detach, cancel, fetch results, and explicitly resume retained incomplete or cancelled runs from verified checkpoints.
- **Credential management:** Keep SSH credentials and named gateway tokens in macOS Keychain. Gateway credentials reach the VM through encrypted SSH and private, memory-backed systemd runtime credentials.
- **Pinned audit dependencies:** Bootstrap installs the Cloudflare skill once for reuse. Runs verify its pinned content digest; missing or changed installations require bootstrap rather than an automatic reinstall.

The local Node.js CLI uses standard-library Python workers and a small Swift Keychain helper. Validation checks report structure and evidence consistency; audit results still depend on model analysis and available source and execution context.

See [audit-flow.md](audit-flow.md) for the step-by-step CLI, VM, job, Cloudflare skill, agent, sandbox, and report flow, including sequence and lifecycle diagrams.

See [roadmap.md](roadmap.md) for the planned private LLM integration with the dedicated chat in `vsc_genai`.

Read [structure.md](structure.md) before changing workspace architecture, security boundaries, job lifecycle, or recovery behavior. It defines component ownership and maintenance rules.

The dated [workspace compliance check](compliance-check.md) records reviewed rule groups, corrections, verification, and remaining validation limits.

## Install the command

From the project directory, run once:

```bash
npm link --ignore-scripts --no-audit --no-fund
auditctl --help
```

This links `auditctl` into your npm command directory. That directory must be on your `PATH`. The local CLI runs directly using Node.js built-in modules, without a build step or third-party npm libraries. Python 3 and Git must also be available locally. The remote audit dependencies are listed below and installed during provisioning/bootstrap. The link points to this checkout, so source changes take effect immediately. Run `npm unlink --global auditctl` to remove it.

## Requirements

Local: Node.js 22+, Python 3, Git, macOS with Swift command-line tools, OpenSSH, and an unlocked Keychain. Password authentication and unencrypted SSH private keys are supported. Linux and Windows keyring backends and keyboard-interactive/MFA login are not implemented.

Remote: Ubuntu/Debian on x86_64 or ARM64, SSH access through an existing administrator, and outbound access for package and skill downloads. Provisioning requires root or sudo privileges. For a password-based admin login, auditctl also supplies the Keychain login password to sudo through stdin; the sudo password must match the login password. SSH-key admin logins require passwordless sudo. Provisioning installs Node.js/npm, Git, and sandbox tools and creates the non-root auditor account.

## Audit dependencies

| Dependency | Purpose | Setup |
| --- | --- | --- |
| [Cloudflare security-audit-skill](https://github.com/cloudflare/security-audit-skill) | Required audit instructions, domain companions, `report-schema.json`, `validate-findings.cjs`, and `validate-coverage-ledger.cjs`. Defines the `quick`, `standard`, and `deep` workflows. | Bootstrap installs the pinned Git revision on the VM at `~/.agents/skills/security-audit`. Its SHA-256 content digest is checked before audits. |
| [OpenAI Codex CLI](https://developers.openai.com/codex/cli/) and model access | Executes reasoning, tool calls, and independent assignments for the default Codex backend. Gateway audits use the Python worker's model/tool loop instead. | Bootstrap installs the pinned CLI version; `auditctl remote codex login --host audit-vm` authenticates it separately. Provider policy/access requirements still apply. |
| [Skills CLI](https://github.com/vercel-labs/skills) | Installs the Cloudflare skill for Codex. Required during bootstrap. | Bootstrap invokes the exact version recorded in `runtime-lock.json`. |
| Node.js/npm, Python 3, and Git | Run the CLI, VM worker, source selection, and report validators; fetch/install pinned tools. | Install Node.js, Python 3, and Git locally. Provisioning installs the VM prerequisites and pinned Node.js distribution. |
| Bubblewrap, util-linux, and systemd with cgroup v2 | Enforce target-check isolation and aggregate job resource limits. | Provisioning installs/configures the VM tools; `remote doctor` verifies their controls. |
| OpenSSH and macOS Keychain/Swift | Encrypt VM transport and retrieve locally stored SSH credentials. | Local prerequisites; save credentials with `auditctl credentials set`. |

Cloudflare's skill is an instruction and validation package, rather than a standalone scanner executable. It depends on the selected agent runtime and model to investigate source code. The worker reads the installed skill through its restricted bridge and runs its validators before accepting a completed audit.

Exact tool versions, the Cloudflare repository URL and Git commit, and the installed skill content hash are recorded in [runtime-lock.json](runtime-lock.json). Upgrading that file is a deliberate dependency change; bootstrap and doctor keep the VM aligned with it. The skill's own license and accompanying files are included in its upstream repository.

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

Bootstrap installs the pinned Codex version under `~/.local` when needed, installs the pinned Cloudflare security-audit skill, verifies its content hash, and checks Codex login status. It does not run an audit. Model authentication is separate from the SSH credentials.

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

Use repeatable `--exclude-dir NAME` options on both preview and run to exclude exact directory names at every depth. Each name must match an actual directory in the workspace; unmatched names cause an error before upload. Empty and Git-ignored directories count; regular files and symlinks do not:

```bash
auditctl preview /path/to/project --exclude-dir build --exclude-dir vendor
auditctl run /path/to/project --host audit-vm --exclude-dir build --exclude-dir vendor
```

Matching is case-sensitive and literal: `build` excludes `build/` and `src/build/`, but not `building/` or an ordinary file named `build`. Supply a name, not a path or glob. These exclusions override Git ignore negations and apply to tracked files too. Names are recorded in the snapshot manifest. Resume uses the retained snapshot; changing exclusions requires a new run.

```bash
auditctl preview /path/to/project
auditctl preview /path/to/project --details
auditctl preview /path/to/project --json
```

The preview shows a file-count and size summary by default. Add `--details` to list selected file paths, or `--json` for the full manifest. Nothing is uploaded. It includes current working-tree contents, uncommitted changes, and untracked files. Git applies the root `.gitignore` and nested `.gitignore` files throughout the workspace, preserving each file’s directory scope, precedence, anchored patterns, and `!` negations. Files matching the final ignore rules are excluded even if tracked. Git’s rule that a child cannot be re-included while its parent directory remains ignored also applies. Preview and upload share exactly the same selection code. Non-Git directories are supported using an isolated temporary Git index and their `.gitignore` files.

Built-in exclusions cover `.git/`, `.auditctl/`, `.aws/`, `.ssh/`, `.codex/`, `.agents/`, `node_modules/`, `__pycache__/`, `audit-results/`, the selected hosts configuration, private key formats, and `.env` files except `.env.example`, `.env.sample`, and `.env.template`. These checks do not guarantee that all secrets are excluded; review the selected paths and keep project ignore rules current. Submodules, symlinks, hard links, and special files are rejected. Source files have no independent size cap: a 5 MiB or larger file is accepted when it fits within the remaining total workspace budget. The workspace limit is 64 MiB by default, with at most 10,000 files. For a larger workspace, pass `--max-workspace-mib 128` to both `preview` and `run`; the worker enforces a hard ceiling of 128 MiB. Large source reads remain paginated and bounded by that total budget. Scratch capacity and upstream validator constraints are separate from the source budget. Narrow the workspace if its total size or file count exceeds these limits.

### Upload and run

Before starting the coordinator or delegated agents, each new worker attempt checks Codex login status and makes one small authentication probe using the selected model with Daybreak enabled. This happens on the VM after upload, inside the job's resource limits and overall timeout. The CLI waits for the result and prints authentication success before the `Run run-…` summary; failure prints the diagnostic instead. Even `--detach` waits for this startup result before returning. Progress shows `checking model authentication`. The fixed probe has no MCP tools or project content and may consume a small amount of model usage. Login checks take at most 20 seconds; the provider probe takes at most two minutes, further bounded by the attempt time remaining.

Codex handles its credential refresh; auditctl does not read, decode, log or copy token values. Missing login, revoked authentication, provider errors, a failed acknowledgement or a probe timeout stops the attempt incomplete before reconnaissance or hunters start. Working files remain available for resume after reauthentication. Every attempt checks again; probes are not cached. `preview`, dry runs and `remote doctor` make no model request.

A successful probe proves that the fixed request succeeded at that time. It does not attest hardware-key authentication or guarantee later Daybreak authorization: a later request can still receive a provider authentication/access error. Existing pinned workers do not gain this startup check automatically.

Start with a bounded quick profile:

```bash
auditctl run /path/to/project --host audit-vm --profile quick --timeout 30
```

`--timeout` is the maximum coordinator execution time in minutes, between 1 and 240; the default is 180. It is not a dollar or token budget. `--model MODEL` selects a Codex model; the default is `gpt-6-sol`. Codex audits use the VM's authenticated account; gateway audits use the credential supplied from local Keychain. Source contents read by agents are sent to the selected model provider.

`--agent-timeout` sets each delegated agent's limit in minutes: default 20, allowed range 1–240. Every agent is also bounded by the overall attempt time remaining. A delegated timeout still ends the audit incomplete; it does not automatically retry the failed task. Both limits appear in the run summary. For example, a two-hour run with a 30-minute per-agent limit:

```bash
auditctl run /path/to/project --host audit-vm --profile standard \
  --model gpt-6-sol --timeout 120 --agent-timeout 30
```

Both CLI time flags accept whole minutes, including `--timeout` on resume. Older commands using seconds (such as `--timeout 7200`) must be changed to minutes (`--timeout 120`); seconds are not auto-detected. Worker state and checkpoints still store seconds.

The per-agent setting is saved with the run and preserved on resume. Existing runs retain their original worker and limits; starting a new run is required to use this change.

Each new run defaults to **4096 MiB (4 GiB) total job memory** and **up to four concurrent delegated agents**, in addition to the coordinator. Override these per run:

```bash
auditctl run /path/to/project --host audit-vm --profile standard \
  --model gpt-6-sol --memory-mib 4096 --max-concurrent-agents 4 --cpu-percent 400
```

`--cpu-percent` sets the shared CPU quota for the entire job: default 100 (one core), allowed range 1–6400. A value of 400 allows up to four cores across the coordinator, agents, MCP processes and sandbox checks; it does not allocate four cores per agent or exceed the VM's available capacity. CPU quota exhaustion throttles execution rather than killing it. Choose a quota appropriate to the VM's vCPU count. The quota appears in the run summary, is saved in job state, and stays fixed on resume.

Sandbox checks default to 180 seconds wall time per call and 120 CPU seconds per process, with 768 MiB address space per process, 64 processes and 64 MiB scratch. Raising the whole-job quota does not remove those limits. These bounds stop runaway local checks; remote model/network waits are not accelerated by extra VM CPU.

Configure these independently with `--sandbox-cpu-seconds` and `--sandbox-wall-seconds` (whole seconds, range 1–3600 each). For example:

```bash
auditctl run /path/to/project --host audit-vm --model gpt-6-sol \
  --sandbox-cpu-seconds 240 --sandbox-wall-seconds 300
```

CPU time is cumulative per process, not elapsed time. The wall limit covers the entire check; agent and overall attempt deadlines may stop it sooner. The external watchdog follows the configured wall limit with bounded termination grace instead of the former 35-second ceiling. Effective check limits are recorded with check results. Both settings are fixed on resume; existing workers retain their old limits. The trusted readiness probe keeps its separate short 20-CPU-second/30-wall-second policy.


`--memory-mib` accepts integers from 512 to 65536; `--max-concurrent-agents` accepts 1 to 8 (default: 4). Memory covers the entire job, not each agent. The coordinator uses `delegate_batch` to run independent assignments concurrently and `delegate` for individual tasks. Worker-held process locks enforce the concurrency ceiling; dependent review stages still wait for their inputs. Set concurrency to 1 for sequential delegation. More concurrency can overlap model requests but shares the job's CPU and memory limits. Settings are recorded in `job.json` and apply to new runs; existing jobs retain their settings.

`--max-agents` sets the total delegated-assignment budget (default 128; integer range 8–1024). This is separate from `--max-concurrent-agents`, which defaults to four running agents at a time. Reconnaissance, hunters, critics, verifiers and failed assignments all count. Coordinator continuation and resume share the same budget and cannot reset it. The worker reserves capacity for required review/verification and may stop before the exact limit when those reserves no longer fit. For a larger audit:

```bash
auditctl run /path/to/project --host audit-vm --model gpt-6-sol \
  --timeout 120 --max-agents 256
```

This applies to new runs. Existing runs keep their original worker and budget; an old 64-assignment run does not gain capacity by resuming. More capacity allows more model work but does not extend the configured timeout.

The CLI creates one in-memory snapshot, hashes every file, uploads it over SSH into a fresh run directory, and verifies it on the VM. Local edits after snapshot creation do not change that upload. The trusted worker is uploaded automatically. Worker code updates take effect on new runs. If `runtime-lock.json` changes, rerun bootstrap (and provisioning when the Node version changes) to install the newly pinned tools.

The command prints the run ID, polls status, then downloads results to `./audit-results/<project-name>-<run-id>/`. A completed job has passed the skill's findings and coverage validators, source integrity checks, and worker consistency checks. Finding files and line numbers must exist in the snapshot; fingerprints must link to coverage units; covered paths must have actual read receipts; and verification must come from real independent agent assignments. Final records are bound to verifier-approved record hashes. `audit-evidence.json` contains the trusted assignment receipts, while `runtime-lock.json` records the pinned tools. These checks do not prove every security claim correct; review the report and evidence.

### Choose a model with `--model`

Use `--model MODEL_ID` (not `--mode`) to select the model for both the coordinator and delegated agents:

```bash
auditctl run ../sdn/versa --host audit-vm --profile standard \
  --model gpt-6-sol --timeout 120
```

Use the exact model ID, including the `gpt-` prefix; `gtp-6-sol` is a typo. Without `--model`, auditctl uses `gpt-6-sol` for both the coordinator and delegated agents. auditctl does not automatically switch models or turn off Daybreak. Resume preserves the original model; changing it requires a new run.

#### Daybreak Blue model guidance

Checked November 25, 2026. OpenAI documents reduced refusals under Daybreak Blue for these mainline models. This describes Daybreak behavior, not guaranteed availability in every Codex account or login method. See the [Daybreak overview and model behavior table](https://help.openai.com/en/articles/20001258-openai-daybreak-trusted-access-for-cyber-overview).

| Model | Model ID for `--model` | Daybreak Blue behavior |
| --- | --- | --- |
| GPT-6 Sol | `gpt-6-sol` | Reduced refusals with approved and enabled access. |
| GPT-6 Luna | `gpt-6-luna` | Reduced refusals with approved and enabled access. |
| GPT-5.6 Sol | `gpt-5.6-sol` | Earlier supported mainline model with reduced refusals. |
| GPT-5.5 | `gpt-5.5` | Earlier supported mainline model with reduced refusals. |

GPT-6.2 Sol and Astra use standard safeguards with Blue; reduced refusals require Red approval. GPT-6.1 Sol, Terra, and Astra also require a Red-approved workspace or organization for reduced refusals. Cyber-specialized models are not included with Blue alone. [Model access troubleshooting](https://help.openai.com/en/articles/20001259-troubleshooting-openai-daybreak).

Use a model included in your approval and supported by the VM's Codex authentication method. If Codex reports that Daybreak is unavailable for a model, or that a model is unsupported with ChatGPT sign-in, select an approved compatible model explicitly. Model IDs are listed in OpenAI's [model catalog](https://developers.openai.com/api/docs/models/all); catalog presence does not grant Codex access.

### Report and result sizes

Shared reports, checkpoint evidence, and downloads have no auditctl-imposed file or bundle byte caps. Report reads are paginated; coordinators must follow continuation offsets to read the whole file. Report writes and MCP requests are not capped at the former 2 MiB/4 MiB thresholds. Safe filenames, no-follow regular-file checks, hash verification, atomic writes, and overwrite protection still apply.

The pinned Cloudflare findings and coverage validators independently limit each structured JSON input to 5 MiB and enforce schema/collection bounds. These are upstream validation constraints, not Markdown-report or download limits. Provider token/context limits and available memory/disk also still apply; result bundles currently use buffered JSON/base64 transfer.

### Use a private Gemini gateway

The optional `gateway` backend uses an OpenAI-compatible HTTPS
`/chat/completions` endpoint with a Bearer token. Model IDs are passed through;
there is no fixed model list. The selected model must support native function
calls. Codex remains the default backend with model `gpt-6-sol`.

Configure a named gateway **locally on your Mac**:

```bash
auditctl gateway set office --url https://your-private-gateway/v1
```

The command prompts for the token without echoing it and saves it in macOS
Keychain under service `auditctl.gateway`, account `office`. The URL is saved in
`~/.config/auditctl/gateways/office.json` on your Mac; that JSON contains no token.
For an internal certificate authority, add `--ca-file /path/to/internal-ca.pem`.
The certificate is saved with the local configuration and TLS verification stays
enabled. The worker must have private-network connectivity to the gateway.
Run `gateway set` again to update a URL, certificate, or token.

To find saved gateway names and confirm their URLs later:

```bash
auditctl gateway list
auditctl gateway list --json
```

Listing reads local configuration only; it does not contact the gateway or read
Keychain tokens. It shows each name, URL, and whether a custom CA is configured.
An invalid configuration is marked so other gateways can still be listed.

You can also inspect the local files directly:

```bash
ls ~/.config/auditctl/gateways/
cat ~/.config/auditctl/gateways/office.json
```

For example, `office.json` corresponds to `--backend-gw office`. In **Keychain
Access**, search for service `auditctl.gateway`; its account field is the gateway
name (`office`, `genai`, or whichever name you chose). Listing configurations does
not verify that the corresponding Keychain token exists or is still accepted.


```bash
auditctl run /path/to/project --host audit-vm \
  --backend-gw office --model gemini-4-carbon-withtools \
  --profile quick --timeout 30 --max-concurrent-agents 1
```

`--backend-gw NAME` automatically selects `--backend gateway`. Names contain 1–64
letters, digits, underscores or hyphens, starting with a letter or digit. The name
is saved with the job and preserved on resume; changing gateways requires a new
run. With `--backend gateway` and no name, configure a local gateway named
`default`. Missing local configurations never fall back to another gateway.

On run/start/resume, the CLI reads the token from Keychain and sends it through
SSH standard input. The worker stages it in a sealed anonymous Linux memory file
and asks systemd to load it as a private service credential. The anonymous source
closes after service startup. Agents read the systemd credential from a
memory-backed runtime directory; systemd removes that credential when the service
stops. The token is never placed in command arguments, environment variables,
job/checkpoint files, reports, or persistent worker configuration. Only the
credential directory path is passed to trusted agent processes. Target sandboxes
do not receive that directory or credential. Worker administrators can still
access running service credentials; memory-backed storage is not a guarantee
against host swap or a compromised host.

Detached runs keep working after SSH disconnects. A new start or resume supplies
a fresh credential from local Keychain. Linux `memfd_create`/sealing and systemd
`LoadCredential` support are required. The worker refuses disk-backed credential
directories and does not fall back to home-directory token files. Existing
worker-side `gateway.json`, named gateway JSON, and token files are no longer
used by new workers; remove any old token copies separately after migrating.
Existing checkpoint jobs retain their original worker implementation.

The gateway receives source content read by audit agents. HTTP redirects are
rejected and gateway HTTP error bodies are not logged.

Start with a small run:

```bash
auditctl run /path/to/project --host audit-vm \
  --backend gateway --model gemini-4-carbon-withtools \
  --profile quick --timeout 30 --max-concurrent-agents 1
```

Authentication preflight requires the model to emit a harmless named tool call.
The coordinator and delegated agents use the same backend/model, with the existing
sandbox, role restrictions, evidence receipts, report validators, resource limits,
and checkpoint continuation. Resume preserves backend/model/gateway; rotate the local token with `gateway set`. Existing provisioning/bootstrap is still needed
for Node, the pinned skill, systemd and Bubblewrap. Gateway execution does not
require Codex authentication or run Codex, although bootstrap still installs it.

This adapter uses bounded non-streaming responses, at most 512 turns and an 8 MiB
conversation limit per agent session. It requires native OpenAI-style tool calls;
there is no prompt-based tool fallback or automatic request retry. Context-limit,
provider, and transport failures leave the run incomplete for inspection/resume.

### Choose an audit profile

For standard/deep audits, the worker continues addressable coverage after a coordinator exits early. It derives pending work from the coverage ledger and uploaded snapshot, saves a worker-owned queue, and starts a fresh coordinator pass with the saved evidence. There is no two-wave limit. All passes share the original attempt timeout and assignment budget. Progress identifies the coordinator pass and pending unit count.

Finding-bearing ledger units retain the skill's `candidate` status after verification. They are pending only while linked final records or required verification are missing or invalid. A verified final `needs_validation` record may retain its external blocker without forcing repeated investigation; changed records require fresh final approval.

Continuation stops for genuine external blockers, provider/authentication/transport or resource failures, cancellation, insufficient agent reserves, or a corrective pass with no recorded progress. It never silently marks unfinished work complete. Quick retains its single-wave policy. These changes apply to new workers; existing checkpoint resumes retain their original worker.

`--profile` selects the Cloudflare skill's coverage and verification workflow. The worker passes the profile to the coordinator; it does not change the model, upload exclusions, sandbox permissions, or execution limits.

| Profile | Coverage and search | Independent verification | Use when |
| --- | --- | --- | --- |
| `quick` | Broader coverage units, exactly one hunter wave, then one final coverage review. No follow-up hunting wave. New work identified by that review is recorded as deferred. | One fresh verifier can handle both when the final record retains its approved hash. A changed record needs fresh final verification. | You want an initial pass, feedback on a small workspace, or a shorter audit with explicitly partial coverage. |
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
auditctl run /path/to/project --host audit-vm --profile deep --timeout 120
```

Actual duration and model usage depend on workspace size, candidate findings, and required verification; there is no fixed cost or duration multiplier between profiles. Selecting `deep` does not automatically extend the timeout. Any profile may finish incomplete if time, worker capacity, model access, or validation requirements prevent completion. The worker defaults to 128 total delegated assignments, configurable with `--max-agents`, and bounds each delegated session to 20 minutes by default, configurable with `--agent-timeout`, or the remaining run time, whichever is shorter.

Each run currently starts without prior-run ledgers. Running `quick` and then `standard` or `deep` starts a new snapshot and audit; the worker does not automatically merge or reuse the previous run's coverage. The prior-evidence behavior described by the skill becomes applicable only when that evidence is supplied through a future reconciliation feature.

### Detached runs and results

To return immediately after starting the job:

```bash
auditctl run /path/to/project --host audit-vm --profile quick --detach
```

While waiting, `run` prints progress approximately every 30 seconds: elapsed time, running/completed/failed agent counts, active assignment purposes, distinct source files read, reports written, and the latest tool activity when available. These are activity counters, not a completion percentage; written reports may still be drafts and files read may be only partially reviewed. A quiet period can mean the model is reasoning or waiting on a request, rather than a stalled job. `status` includes the same progress data in JSON. Existing jobs expose counts from their saved evidence, but tool activity timestamps require a job started with the updated worker.

In an interactive terminal, only the final audit result is colored: `Audit completed` is green and every other terminal result is red. Normal progress messages remain plain. Redirected output and terminals using `NO_COLOR` or `TERM=dumb` remain plain text.

The VM worker runs independently of SSH. If polling is interrupted or the connection drops, reconnect using its printed run ID:

```bash
auditctl status <run-id> --host audit-vm
auditctl logs <run-id> --host audit-vm
auditctl fetch <run-id> --host audit-vm
```

Logs are available after the Codex session finishes; use status while it is running. Controller event logs retain a bounded tail rather than stopping a long audit merely because source-read events filled the log buffer. Job status records `events_truncated` when older events were dropped. Target-check stdout still has a hard output limit. `fetch --output /absolute/path/to/new-results` selects another destination. Downloads verify hashes, reject symlinked directories and unexpected filenames, and refuse to overwrite an existing directory. auditctl imposes no per-file or total result-download size cap; fetch transport also disables the ordinary command-output byte ceiling.

To cancel a running job:

```bash
auditctl cancel <run-id> --host audit-vm
```

Queued, running, and uploaded jobs can be cancelled. Cancellation stops the whole systemd service cgroup and its descendants before finalizing the incomplete report. Missing or failed worker services are recovered to an explicit incomplete state when status is checked. Failed checks, model timeouts, invalid reports, and cancellations produce an explicit incomplete report. The foreground `run` command exits with status 2 for an incomplete or cancelled result. No missing report is treated as a clean audit.

If service startup fails, the snapshot remains uploaded and can be retried without uploading it again:

```bash
auditctl start <run-id> --host audit-vm
```

### Resume an incomplete audit

New runs save checkpoints as reports and agent results arrive. Once the service stops, the worker seals a checkpoint containing file hashes, configuration, assignment evidence, and progress. Incomplete, failed, and cancelled runs retain their uploaded source and agent working files.

```bash
auditctl resume <run-id> --host audit-vm --timeout 120
```

Resume keeps the run ID and creates a new attempt. It verifies the source snapshot, saved evidence, original worker code, runtime pins, and configuration. A fresh coordinator reads the existing reports and completed agent replies through `read_checkpoint`, reuses valid assignments and record verification receipts, and continues unfinished work. Interrupted assignments are marked failed and must be performed again when still required. This restores saved work, not the model's interrupted reasoning or native conversation state. Final source and report validation are still mandatory.

The optional timeout is a fresh execution budget for the resumed attempt; omitting it keeps the previous setting. Model, profile, memory, CPU quota, concurrency, total assignment budget, sandbox limits, and the per-agent timeout remain unchanged. `--detach` starts the attempt without waiting. If service startup fails after preparation, use `start` to retry the prepared attempt. A run supports at most 32 resumptions and retains its original total assignment budget across attempts.

Before restarting, auditctl archives the previous attempt's reports, checkpoint, job state, and available event/check/evidence logs under `attempts/attempt-N/` on the VM. New downloads use `audit-results/<project-name>-<run-id>-attempt-N/` to preserve the earlier local results. `job.json` includes attempt history; the normal download contains the latest attempt and does not bundle all archived attempts.

A recorded provider policy block is never retried automatically. After provider access is actually resolved, explicitly acknowledge that when resuming:

```bash
auditctl resume <run-id> --host audit-vm --policy-access-resolved --timeout 120
```

The flag records your confirmation; it does not grant access or bypass provider safeguards. A repeated block ends the attempt incomplete again. Runs created before checkpoint support, or whose working files were already cleaned up, require a new run. Updating the CLI cannot add checkpoints or change the cleanup hook inside an already-running older worker.

A provider-blocked or otherwise incomplete audit is not restartable with `start`; resolve the cause and create a new run. Concurrent start requests are serialized so only one worker launches.

### Worker isolation

Codex's native shell, user configuration, hooks, plugins, apps, and native subagent execution are disabled for audit runs. The worker checks the runtime's tool inventory before making a model request. The coordinator uses a trusted MCP bridge for source reads, skill reads, report writes, and delegation. Each delegated agent is a fresh Codex process with read/check capabilities; only the coordinator can write shared reports or delegate further. Verifier assignments receive the exact proposed record, its hash, and a structured reply contract. Source and skill readers return continuation line/column offsets and `truncated` explicitly; long lines can be read completely without losing their tails.

Every job runs as a persistent systemd user service with aggregate limits covering the coordinator, delegated agents, MCP processes, and target checks: **4 GiB memory by default (configurable with `--memory-mib`), zero swap, 256 tasks, and 100% CPU quota by default (one CPU, configurable with `--cpu-percent`)**. Kernel cgroup values are checked against the job's configured memory and CPU limits before target execution. The service also has a maximum runtime and kills its entire control group on stop. A machine without these controls fails preflight.

Target code runs only through `sandbox_exec`, in a fresh Bubblewrap namespace: external networking is disabled, source and toolchain are read-only, credentials and the host home are absent, and environment variables come from an explicit allowlist. Each check gets a disposable 64 MiB scratch filesystem, a 180-second wall limit and 120 CPU seconds per process by default, 768 MiB address space per process, at most 64 processes for the sandbox user namespace. auditctl does not set descriptor or individual-file size limits; inherited OS limits and the total scratch capacity still apply. The process limit is applied inside the sandbox user namespace so controller threads do not prevent namespace creation. Only bounded stdout evidence is retained; scratch files are discarded. Checks that cannot fit these controls must remain `needs_validation`.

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

The provisioner preserves existing authorized keys, enforces SSH file permissions, and installs Git, Python, Bubblewrap, uidmap, util-linux, and download prerequisites using apt. The exact Node.js version in `runtime-lock.json`, including npm/npx, comes from the official HTTPS distribution with SHA-256 verification. It is installed under `/opt/auditctl`; bootstrap adds it to PATH without replacing the system Node installation. Provisioning enables lingering for `auditor`, so its user service manager and audit jobs survive SSH disconnects. On an existing VM, run `auditctl remote prepare-worker --host audit-admin` once to configure only that service persistence.

Provisioning performs a bounded unprivileged Bubblewrap namespace smoke check. It fails if namespace policy blocks it; it does not disable AppArmor, enable privileged groups, or grant auditor sudo. The run worker enforces the sandbox policy and repeats its health checks before executing target checks. Existing sudoers rules must be reviewed separately. No SSH daemon configuration is changed.

## Bootstrap behavior

Bootstrap checks Linux, non-root execution, and prerequisites; creates private per-user directories under `~/.local/share/auditctl`; installs the exact pinned Codex version through npm with the user-owned prefix `~/.local`; checks out the pinned skill Git commit; installs it using the pinned Skills CLI; verifies installed skill content; and checks login status. A matching Codex installation is reused. Runtime drift is rejected by doctor and before audit execution. Bootstrap does not use sudo, upload a workspace, run an audit, or make a model request.

`runtime-lock.json` currently pins Node.js `24.22.3`, Codex `0.172.0`, Skills CLI `1.9.0`, and skill commit `c1c8a8c1471069fb0e188eeaff69b8e8db6564a8` plus its SHA-256 content digest. Update this reviewed file deliberately when upgrading, then reinstall and repeat the health checks. OS packages are still supplied by the VM's apt repositories.

## Development checks

```bash
npm test
```

To run the regression suite inside an isolated VM sandbox, with no external network or mounted credentials:

```bash
npm run test:sandbox -- --host audit-vm
```

The sandbox uses a disposable source copy and bounded scratch storage, with explicit CPU, memory, process, scratch-storage, and time limits. It makes no model requests and removes its temporary source copy afterward.

Explicit VM integration checks use trusted sleep/failure fixtures, verify aggregate limits and cancellation/recovery, remove their test runs, and make no model requests:

```bash
npm run test:vm -- --host audit-vm
```

## Model service failures

Failed delegated sessions append their bounded process-output tail to `events.jsonl`, labeled with agent ID, purpose, exit code and reason code. This includes unreadable/malformed replies and failed verifier checks even when the model process exits successfully. Plain startup errors are included in the failure message when available. Older worker versions discarded those tails, so a generic exit code with an empty agent reply may not be diagnosable from a retained older run. A successful authentication probe does not establish that subsequent delegate startup or provider access will succeed.

auditctl explicitly passes `-c daybreak=true` to both coordinator and delegated Codex commands. This works with user configuration disabled and requires approved Daybreak access on the VM's authenticated account/workspace or API project. Updating the local worker applies this setting to new runs; existing runs and checkpoint resumes retain their original worker code.

A coordinator can also deliberately declare an audit incomplete because coverage or evidence is missing. The worker preserves that specific reason in status and report metadata rather than replacing it with only a completion-marker validation error. An incomplete declaration is not converted into a successful result.

If Codex exits with a model error, the worker records its message in job status and the incomplete report. Delegated-agent errors also retain their provider message and reason code in assignment receipts, rather than becoming only `agent_exit_1`. A cybersecurity policy block is classified as `model_policy_block`. The worker does not retry the request automatically or change the prompt to bypass the block.

If the provider reports that content was flagged for possible cybersecurity risk, follow the access instructions in its error. OpenAI's error may direct authorized security work to [organization status and access](https://platform.openai.com/settings/organization/status-and-access). Access approval and model policy are controlled by the provider; a successful VM login or sandbox check does not grant that access. After access is resolved, start a new run. Existing incomplete reports remain incomplete.

For older runs that only report an exit code, inspect the downloaded `events.jsonl` for `error` or `turn.failed` events. Logs may include source excerpts, so review them locally rather than sharing the complete file.

## Automatic VM cleanup

After a **successfully completed** job's service stops, auditctl removes its uploaded `source/` and agent `control/` working directories, including temporary replies and schemas. Incomplete, failed, and cancelled runs retain these directories and their worker code for explicit checkpoint resume. Before successful cleanup, auditctl saves assignment and source-read receipts to `audit-evidence.json` and preserves the final progress counters. Shared worker files are removed only when no uncleaned job references them; pending uploads, retained failures, and running jobs keep their workers.

Reports, event/check logs, the worker diagnostic log, manifest, runtime lock, validation results, and job status remain on the VM for review and repeated downloads. Logs and reports can still contain source excerpts. Installed tools, the Cloudflare skill, and authentication remain available for future audits. This is execution-data cleanup, not secure erasure or automatic expiration of saved results.

New runs use a systemd post-stop hook, so checkpoint sealing and successful-run cleanup also work after SSH disconnects or forced termination. `status`, `fetch`, or `cancel` can retry finalization once the service has stopped. A `cleanup_error` in status means finalization needs attention; retained files do not automatically expire. An uploaded job whose startup failed remains intact for `start` to retry.

## Current scope

The pipeline supports Codex on a provisioned Ubuntu/Debian VM and local macOS Keychain credentials. Other model runtimes, automatic VM creation, live log streaming, automatic expiration of saved results, and prior-run reconciliation are not implemented. Full audits require a compatible Codex CLI; unsupported runtime flags or native tools stop the run with an explicit blocker.

### Final report integrity

On successful completion, auditctl generates `REPORT.md`, `FINDINGS-DETAIL.md` and `NEEDS-VALIDATION.md` from the validated `findings.json`. Detail reports present an overall summary followed by readable descriptions and all record fields in Markdown; `architecture.md` remains model-authored context. Incomplete runs retain draft reports for diagnosis and resume. Displayed logs escape terminal controls, while downloaded evidence retains its original bytes. Independent VM operators should use separate Unix accounts.
