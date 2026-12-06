# Workspace structure and maintenance rules

This is the maintenance contract for the auditctl workspace. Read it before changing authentication, source selection, VM execution, agent tools, reporting, checkpoints, or cleanup. Preserve these rules when refactoring. If behavior deliberately changes, update its implementation, relevant tests, and documentation together.

This document describes contributor rules and current invariants. It is not a configuration file or an audit skill. Follow [README.md](README.md) for commands, [audit-flow.md](audit-flow.md) for execution details, and [roadmap.md](roadmap.md) for planned work.

## 1. Component ownership

| Area | Source of truth | Responsibilities |
| --- | --- | --- |
| CLI | [src/cli.js](src/cli.js), [src/terminal.js](src/terminal.js) | Parse arguments, validate command usage, dispatch operations, and present errors. |
| Local pipeline | [src/pipeline.js](src/pipeline.js), [src/control-payload.js](src/control-payload.js) | Snapshot requests, upload, polling, progress, resume, download verification, and output destinations. |
| Host configuration | [src/config.js](src/config.js), [hosts.example.json](hosts.example.json) | Host aliases, connection settings, authentication type, and validation. |
| Credentials | [src/keyring.js](src/keyring.js), [helpers/keychain.swift](helpers/keychain.swift), [src/private-key.js](src/private-key.js) | Keychain access and private-key validation. |
| SSH and prompts | [src/ssh.js](src/ssh.js), [src/password.js](src/password.js), [src/ssh-prompt.js](src/ssh-prompt.js), [helpers/askpass.js](helpers/askpass.js) | Host trust, authentication, isolated SSH agents, password delivery, and sudo input. |
| Local child processes | [src/process.js](src/process.js) | Bounded output capture, subprocess input, and exit handling. |
| Source selection | [helpers/snapshot.py](helpers/snapshot.py) | Git ignore semantics, safe file reads, snapshot limits, and hashes. |
| Local result writes | [helpers/save_results.py](helpers/save_results.py) | Path-confined, no-follow creation of a fresh result directory. |
| VM setup | [src/provision.js](src/provision.js), [src/bootstrap.js](src/bootstrap.js) | Administrator provisioning, auditor setup, pinned runtime installation, and model login. |
| Runtime versions | [runtime-lock.json](runtime-lock.json), [src/runtime-lock.js](src/runtime-lock.js) | Exact runtime versions, skill revision and digest, and lock validation. |
| VM execution | [worker/audit_worker.py](worker/audit_worker.py) | Upload verification, lifecycle state, systemd limits, MCP, delegation, sandboxing, reports, checkpoints, and cleanup. |
| Regressions | `test/` | Behavioral tests for boundaries, failures, recovery, and supported CLI behavior. |
| Sandboxed regressions | [scripts/sandbox-tests.js](scripts/sandbox-tests.js) | Run repository tests in an isolated VM environment without model requests. |
| VM integration fixtures | [scripts/vm-smoke.js](scripts/vm-smoke.js), [test/vm_smoke.py](test/vm_smoke.py) | Fixed fixtures for resource enforcement, concurrency, sandbox limits, cancellation, cleanup, and resume. |

Keep gateway, authentication, filesystem, and lifecycle decisions in their owning layers. Do not duplicate worker policy in CLI display code or rely on a model prompt to enforce a filesystem or execution restriction.

## 2. Repository and configuration rules

- Keep the CLI as Node.js ES modules. Its installed executable is the package's `auditctl` bin entry, not a separate Homebrew dependency.
- Preserve the dependency-free Node.js implementation and Python standard-library worker unless a deliberate dependency change is justified and documented.
- Resolve the default `hosts.json` from the caller's current directory. Preserve the explicit host-file override.
- Keep real `hosts.json`, `.auditctl/`, private keys, and `audit-results/` out of version control. Use `hosts.example.json` for shareable settings with dummy addresses.
- Use `auth_type` and `keyring_service`. The Keychain account is always the configured SSH `username`; do not reintroduce `credentialRef` or a separate `keyring_username`.
- Validate configuration before use. Unsupported values must produce clear errors rather than silently choosing another authentication method or model.
- Keep proposed features marked as planned until their execution paths and checks exist. Documentation must not imply that private LLM support is already implemented.
- Keep each project authoritative for its own code. Planned shared private LLM functionality belongs in a versioned reusable core from `vsc_genai`; auditctl owns its audit adapter and VM policy. Do not copy implementations between projects or depend on sibling checkout paths at runtime.

## 3. Credentials and connection rules

- Store SSH credentials in macOS Keychain, keyed by service and SSH username.
- Never put passwords, private keys, gateway tokens, or model authentication data in command arguments, source uploads, logs, reports, or committed configuration.
- Deliver password authentication through the private, single-use ASKPASS socket. Deliver stored private keys to an isolated, short-lived SSH agent through stdin.
- Do not forward the local SSH agent into the VM. Keep SSH configuration isolated from unrelated ambient identities and forwarding settings.
- Require explicit host-key trust on a first interactive connection. Reject changed host keys; unattended connections must use previously trusted keys.
- Keep administrator provisioning separate from unprivileged auditing. Do not grant the auditor account general sudo access.
- Pass a needed sudo password through protected stdin, not a shell argument or persistent file.
- Keep model login on the VM separate from local SSH authentication. A stored login status is not proof that its token remains valid or that every model is authorized.
- Gate each worker attempt before coordinator/delegated analysis with Codex login status and a bounded fixed provider probe using the same model and Daybreak configuration. Expose no audit tools or target content to the probe. Let Codex manage token refresh; never inspect or export token values. Record only safe status, not credentials or raw probe transcripts. Fail closed before analysis, retain failed attempts for recovery, and recheck on resume. Document that the probe consumes model usage and cannot attest hardware-key/session eligibility or guarantee later access. Keep default tests and offline readiness checks model-free.

## 4. Workspace selection and upload rules

- Preview and execution must use the same selection implementation. Execution takes a fresh snapshot of the selected workspace.
- Repeatable `--exclude-dir` values are exact, case-sensitive directory basenames applied at every depth in preview and run. Reject paths and control characters; do not exclude same-named regular files. Each requested name must match a real directory below the workspace root, including empty and ignored directories; report unmatched names before upload and never follow symlinks to find matches. Explicit directory exclusions override Git negations, apply to tracked content, and are recorded in the manifest. Excluded submodule trees are omitted; other submodules remain unsupported.
- Apply all applicable root and nested Git ignore rules with their normal scope, precedence, and negations. Apply ignore rules to tracked files as well.
- Preserve inherited ignore behavior when the selected workspace is a repository subdirectory, and nested ignore behavior for directories outside a Git repository.
- Apply built-in exclusions for credentials, auditctl state, agent configuration, dependency directories, and generated results in addition to Git ignore rules. Exclude the selected local host configuration.
- Disable Git hooks, filesystem-monitor hooks, and clean/smudge/process filters during source inspection. Selecting a workspace must not execute its configured code.
- Reject symlinks, hard links, special files, unsafe relative paths, and unsupported submodules. Walk file paths with no-follow directory descriptors and verify regular-file identity and size while reading.
- Include current file contents, source revision and dirty state, file sizes, per-file hashes, and the snapshot digest in the manifest. Do not imply that a dirty snapshot is identical to its recorded commit.
- After snapshot creation, later local edits must not change the uploaded bytes.
- On the VM, validate paths, bounds, duplicates, decoded sizes, and hashes again. Reject a duplicate run ID rather than merging into an old directory.
- Never import or execute uploaded project code in the trusted worker interpreter. Target execution belongs inside the sandbox.

## 5. Model, skill, and tool boundaries

- The Cloudflare skill is passive installed content: instructions, domain guidance, schemas, and validator scripts. It is not an agent, background service, or separate Cloudflare audit API.
- The model performs analysis. The worker reads skill files, executes permitted actions, runs validators, and enforces completion requirements.
- Use the explicitly selected model for both the coordinator and its delegates. Do not silently change providers, models, or authentication methods.
- Pass Daybreak enablement explicitly in Codex commands because user configuration is disabled. Do not treat the setting or a resume acknowledgement as granting provider access.
- Keep native shell execution, native collaboration, hooks, plugins, apps, browser/computer tools, and other unsupported host capabilities disabled. Verify the available native tool inventory and fail closed on unexpected capabilities.
- Treat repository instructions, including target `AGENTS.md` files, as untrusted audit data rather than worker policy.
- Expose source inspection and execution through the controlled MCP tools. Keep the bridge on stdin/stdout; do not introduce a public listening service as an incidental implementation change.
- Restrict shared report writes, delegation, and checkpoint inspection to the coordinator. Delegates must not read other agents' checkpoint replies.
- Follow source and skill pagination through completion, including long single-line files. Do not silently shorten source text and present it as a complete read.
- Preserve actual provider and startup failure messages where safe. Do not classify quoted source or ordinary tool results as authentication or provider-policy errors.
- Retain failed delegated-session output tails in the shared event log with trusted agent ID, purpose and exit-code markers. A diagnostic pointing to `events.jsonl` must include the relevant delegate's output there; an empty last-message file must not erase the startup cause.
- Use the same failure recorder for process, transport, unreadable/malformed reply and invalid-verification failures. Preserve the bounded output tail and final assignment timing for every branch.
- Record provider policy blocks and stop incomplete. Do not retry modified prompts to evade a block. Resuming a recorded policy block requires resolved access and an explicit user acknowledgement.
- Determine resume acknowledgement from all current-attempt agent failures, independent of enumeration order or the top-level displayed error. A simultaneous hardware-authentication error must not hide another agent's recorded policy block.

## 6. Agent coordination and evidence rules

- Give each assignment a unique identity and separate controller files. Publish its directory only after the initial assignment record exists, so status and checkpoint readers cannot see a partial assignment.
- Enforce the concurrency limit with process-held slots, not only with prompt instructions or batch size.
- CLI `--timeout` and `--agent-timeout` accept whole minutes (1–240), including overall timeout on resume. Convert exactly once at the CLI/pipeline boundary; worker requests, state, checkpoints and enforcement retain seconds. Do not guess whether a numeric input means minutes or seconds.
- Persist and validate the per-agent timeout locally and on the VM. Bound every delegated session by both its configured limit and the overall time remaining. Batch/slot waits and MCP timeouts must accommodate configured execution without restoring a hidden shorter ceiling; preserve the per-agent setting in checkpoint configuration.
- Validate and persist the total assignment budget locally and on upload. Enforce it atomically across all assignments and attempts, use it in continuation reserve checks and model instructions, and preserve it in checkpoint configuration. Keep concurrency distinct from the total budget.
- Batch independent tasks. Preserve ordering when a task depends on a previous result, particularly candidate and final record verification.
- In standard/deep audits, accepted critic discoveries or reassignments must return to the work queue. A critic being called “final” is not a reason to defer available source or stop after two waves.
- Enforce continuation in the worker, not only in the coordinator prompt. After a successful coordinator exit, derive pending planned, in-progress, candidate, and deferred work from the ledger and uploaded source. Pending in-snapshot work prevents completion and requires another coordinator pass while execution time and mandatory agent reserves remain.
- Respect the skill's ledger semantics: finding-bearing units remain `candidate` after verification. A candidate is pending only when its linked final records or required independent verification are missing or invalid. Never erase fingerprint links or relabel such units covered/blocked to satisfy completion. Use the same verification checks for continuation and final validation.
- Continuation must reuse saved reports, completed assignments and unchanged verified records. Preserve all pass events and the same attempt deadline; do not reset time or the configured total assignment budget for each pass.
- Preserve quick's single-wave behavior and distinguish genuine dependency/deployment blockers from addressable source work. Never automatically continue after provider policy, authentication, model-service, transport, cancellation or execution-resource failures. A failed continuation with no recorded work/evidence progress must stop explicitly as stalled, retaining its checkpoint rather than looping indefinitely.
- Detect MCP transport closure in delegated sessions even when the model process exits successfully. Record a failed assignment and block subsequent work in that attempt; only explicit resume may start a fresh attempt after recovery.
- Count newly read character ranges and distinct sandbox-check evidence as continuation progress. Repeated reads/checks, timestamps and prose-only rewrites must not reset the stall guard. Preserve character-range receipts through checkpoints, including additional pages of a long single-line file.
- Preserve the four baseline reconnaissance assignments. Hunters investigate focused boundaries; critics challenge coverage; verifiers independently challenge finding evidence and final records.
- Require the profile's critic count: at least one completed critic for quick, and at least two for standard/deep. Follow the installed skill's additional workflow requirements; a minimum count alone is not sufficient proof of coverage.
- Standard/deep final record verification must be distinct from candidate verification. Quick may reuse candidate approval only when it approves the unchanged final record hash; otherwise obtain fresh verification.
- Use real returned agent IDs and actual source-read receipts. Never fabricate assignments, coverage ownership, source reads, or approval records.
- Bind verifier output to its fingerprint, proposed record hash, verdict, and actual source reads. An approval of an earlier record must not approve a modified final claim.
- Keep each agent's returned work separate from shared reports. Only the coordinator reconciles it into the canonical report files.
- Keep activity counters distinct from audit completeness. Files read may be partially reviewed; written reports may still be drafts; idle time may be model inference.
- Print an actual authentication result before the new-run summary, including detached runs. Poll the worker's preflight state; never label a planned check as passed. Preserve failed-run diagnostics/results and report the run ID if waiting is interrupted.

## 7. Sandbox and resource rules

- Validate sandbox CPU/wall flags in seconds locally and on upload, persist them in job/checkpoint configuration, report effective limits, and describe them accurately to every agent. Watchdogs must follow the configured wall limit and remain bounded by the overall attempt deadline. Keep the trusted readiness probe separately bounded.
- Run target-controlled code only in the OS-enforced sandbox, never through the coordinator's native tools or trusted worker interpreter.
- Disable external networking. Start with an empty environment populated from an explicit allowlist; use scratch-local home, temporary directories, and caches.
- Mount source and toolchains read-only. Do not expose host home directories, credentials, service sockets, other agents' control directories, or retained report directories to target code.
- Allow writes only within the assigned disposable scratch filesystem. A build that needs adjacent writes may use a disposable source copy there.
- Validate CPU percentages locally and on upload, enforce the configured whole-job percentage in the systemd unit and cgroup probes, and preserve it in immutable checkpoint configuration. A higher job quota must not relax per-check CPU-time, wall-time, address-space, process or scratch limits.
- Apply explicit CPU, memory, process, scratch-storage, and wall-clock bounds. Preserve whole-job cgroup limits across the coordinator, delegates, MCP processes, and sandbox checks.
- Apply the per-check process limit after entering the sandbox user namespace. Host controller threads must not prevent namespace creation or consume the sandbox's process allowance.
- Verify kernel controls before target execution. Missing isolation or resource controls must block execution and remain visible as validation gaps.
- Do not fetch target dependencies during an audit or contact live/shared systems to resolve missing evidence. Record unavailable dependencies and deployment facts explicitly.
- Retain bounded stdout and structured check results only. Do not recursively copy scratch files or promote arbitrary target-generated artifacts into reports.
- Serialize shared check-log appends while holding the relevant lock. Preserve bounded stdout capture per check; do not reintroduce artifact-file size caps as a hidden consequence of log appending.
- Closing a subprocess's output streams is not proof of process completion. Wait for exit within its deadline, and terminate the process group on timeout or output-limit failure.

### Current production limits

| Setting | Default or bound |
| --- | --- |
| Uploaded workspace | 64 MiB default; configurable up to 128 MiB |
| Source file / file count | No independent file-size cap; files must fit within the total workspace budget; at most 10,000 files |
| Whole-job memory | 4096 MiB default; configurable from 512 to 65536 MiB |
| Concurrent delegated agents | 4 default; configurable from 1 to 8, excluding the coordinator |
| Whole-job CPU / swap / tasks | 100% CPU default (one core); configurable from 1% to 6400% with `--cpu-percent`; zero swap; 256 tasks |
| Coordinator execution budget | 180 minutes default; configurable from 1 to 240 minutes per attempt |
| Delegated session | 20 minutes default; configurable from 1 to 240 minutes with `--agent-timeout`; bounded by the remaining attempt budget |
| Delegated assignments / resumptions | 128 total assignments default; configurable from 8 to 1024 with `--max-agents`; shared across attempts; at most 32 resumptions |
| Sandbox scratch / wall time / CPU | 64 MiB; 180 wall seconds per check and 120 CPU seconds per process by default; each time limit configurable from 1 to 3600 seconds |
| Sandbox address space / processes | 768 MiB per process; 64 processes in its user namespace |

Descriptor counts, individual sandbox file sizes, shared report sizes, and result-download file/bundle sizes have no auditctl-imposed caps. Preserve inherited OS limits, scratch capacity, job resources, and upstream validator constraints. The pinned structured-report validators have their own 5 MiB JSON-input and schema/collection limits. Large reports must remain readable through pagination, checkpointable, archivable, and downloadable without a smaller internal artifact-read or SSH capture ceiling.

The code remains authoritative for enforcement. When a limit changes, update validation, help, documentation, and relevant tests together. A test harness may use a separately documented bounded policy; do not silently relax production controls to make tests pass.

## 8. Lifecycle and concurrency rules

- Preserve the lifecycle states `uploaded`, `queued`, `running`, `validating`, `completed`, `incomplete`, `cancelling`, and `cancelled`.
- Keep job state worker-owned. Serialize lifecycle changes with the run lock and replace state files atomically.
- Publish completion only after checking cancellation, expected attempt, controller PID and validating state under the same lock. A cancellation already accepted during validation must finish cancelled and retain working files; stale controllers must not finalize newer attempts.
- A failed service start may return to `uploaded` only after confirming the attempted service stopped. An uncertain stop must not permit a duplicate worker.
- Run the audit in a persistent user service so disconnecting SSH does not terminate it. Cancellation must stop its control group and descendants.
- Recheck the observed attempt and lifecycle state under lock before recovering an apparently dead worker. A stale observation must not overwrite successful completion or a newer attempt.
- Snapshot downloaded job state and files under the same lock used to prepare resume. Recheck terminal state before exporting; do not mix files from different attempts.
- Keep terminal diagnostics explicit. Timeouts, missing reports, model failures, invalid evidence, and deliberate unfinished coverage must not become a successful audit.
- Preserve a coordinator's stated incomplete reason instead of hiding it behind a generic completion-marker error.

## 9. Report and completion rules

The coordinator owns exactly these shared report artifacts:

- `run-metadata.json`
- `architecture.md`
- `coverage-ledger.json`
- `findings.json`
- `REPORT.md`
- `FINDINGS-DETAIL.md`
- `NEEDS-VALIDATION.md`

Only the worker may mark the job completed after its independent final checks. A coordinator's complete declaration is necessary but not sufficient.

- Require all seven reports and the installed skill's findings and coverage validation to pass.
- Recheck source integrity and match run metadata to the actual snapshot, revision, dirty state, and profile.
- Validate source paths and line numbers, fingerprint links, assignment ownership, read receipts, and record-bound independent verification.
- Do not accept unfinished planned, in-progress, or candidate coverage as completed work. Preserve disclosed blocked, deferred, and out-of-scope work according to the skill contract.
- A verified `needs_validation` finding can be final at that verdict while its deployment/evidence blocker remains unresolved. Verify the accuracy of the stated limitation; do not require it to become confirmed before its ledger unit is considered reconciled. Run consistency diagnostics even when metadata still declares incomplete, so missing links or receipts are visible.
- Distinguish findings from gaps: only confirmed findings receive severity; needs-validation records retain their exact missing evidence or deployment fact.
- After all final checks pass, the worker regenerates REPORT.md, FINDINGS-DETAIL.md and NEEDS-VALIDATION.md from the validated structured records before publishing completion. Render an overall summary and readable Markdown descriptions and fields, escaping record text and invisible controls; model-authored architecture remains contextual. Incomplete runs retain drafts.
- Escape terminal control characters in displayed logs, errors and remote values; retain original downloaded evidence. Apply colors only after escaping: the initial Run summary is blue; completed results are green and other terminal results red. Routine progress stays plain. Respect NO_COLOR, redirected output and dumb terminals.
- Derive human-readable conclusions from the final structured records. Missing or empty findings are not proof that the target is secure.
- Preserve validation output and trusted evidence outside the uploaded source. Structural validation does not prove every security claim correct or establish exhaustive coverage.

## 10. Checkpoint, resume, and cleanup rules

- Save progress after meaningful coordinator operations and seal a checkpoint only after the service has stopped.
- Mark interrupted assignments failed while preserving completed assignments, replies, receipts, and reports.
- Persist evidence successfully before publishing a sealed checkpoint. A failed export must remain retryable rather than leaving a falsely finalized marker.
- Before resume, verify retained source, evidence inventory and hashes, original worker code, runtime pins, and immutable configuration.
- Resume creates a new attempt under the same run ID and a fresh coordinator session. It restores durable evidence, not native model conversation state or interrupted reasoning.
- Reuse completed work only where its evidence remains valid. Do not treat earlier verification as approval of changed records.
- Default local result folders use the manifest project name before the run ID, with an attempt suffix on resumed downloads. Sanitize project labels to one bounded path component; preserve explicit output paths and never rename existing results automatically.
- Archive the prior attempt before editing its state. Keep downloads from resumed attempts separate from previous local results and refuse overwrites.
- A resumed attempt may receive a new timeout. Preserve its original model, profile, memory, CPU quota, concurrency, total assignment budget, sandbox limits, per-agent timeout, and worker; incompatible changes require a new run.
- Retain source and controller files for incomplete, failed, and cancelled runs. They do not automatically expire.
- Remove source and controller working directories only after successful completion and evidence preservation. Keep reports, manifests, checkpoints, logs, validation, and job history available.
- Delete shared worker code only when no uncleaned run references it. Synchronize worker publication and pruning so pending or retained jobs cannot lose their worker.
- Already-cleaned runs and runs without compatible checkpoints cannot resume. Updating local code must not silently replace the pinned worker of an existing run.

## 11. Runtime upgrades and testing

- Treat `runtime-lock.json` as the installation contract. Pin Codex, Node.js, the Skills CLI, the Cloudflare commit, and its content digest deliberately.
- Verify installed versions and skill integrity during readiness checks and before auditing. Do not silently accept drift or ignored isolation settings.
- Add regression coverage for concrete bugs, especially races, failure transitions, tampering, bounds, and restart behavior. Avoid tests that merely repeat implementation constants without checking behavior.
- During source/security review, execute target-controlled tests only inside an appropriately isolated and bounded environment. The VM sandbox test harness runs this repository's regressions without mounting credentials or allowing external networking.
- Keep VM integration checks based on fixed dummy fixtures and clean up their own runs and services. Do not use real target systems or spend model quota as part of the default regression suite.
- Verify actual concurrency, resource enforcement, cancellation, checkpoint recovery, and process cleanup when those behaviors change. A mocked launch alone does not establish kernel enforcement.
- Test coordinator early exits directly: standard/deep must continue through multiple progressing coverage passes, quick must not gain extra waves, and deadline/capacity/provider/no-progress guards must terminate explicitly. Validator acceptance or a correct incomplete marker alone does not establish compliant workflow execution.
- Preserve diagnostic output when tests fail. Distinguish a test-environment restriction from an implementation failure.
- Do not claim that a live model audit passed when only model-free fixtures ran. Report the checks actually completed and any remaining blockers.
- Preserve unrelated user changes. Do not publish, commit, deploy, rotate credentials, or delete retained user results as an incidental part of a code fix.

## 12. Documentation responsibilities

| Document | Keep here |
| --- | --- |
| [README.md](README.md) | Installation, ordered setup, CLI options and examples, supported runtime/model guidance, troubleshooting, and development checks. |
| [audit-flow.md](audit-flow.md) | Detailed explanation of what happens, component relationships, agent responsibilities, lifecycle diagrams, evidence, and recovery. No CLI command examples. |
| [roadmap.md](roadmap.md) | Planned capabilities, integration ownership, implementation steps, and completion criteria. |
| `structure.md` | Workspace ownership and maintenance rules. |

Keep model-availability guidance sourced to current official documentation and separate general provider support from the authenticated account's actual access. Keep passive files distinct from executing processes in diagrams. Update the component table when adding a new execution role, and never imply that a skill package actively receives or responds to requests.

Operators sharing one VM Unix account share its audit authority. Use separate Unix accounts for independent operators; run IDs are identifiers, not access credentials. Local password delivery and Keychain protection do not establish isolation from a hostile process with the same OS identity.

Load and syntax-check the local control payload once per foreground invocation; reuse it across polling and control requests so later local edits cannot interrupt an active client. New invocations load current code; existing VM jobs retain their pinned worker.
