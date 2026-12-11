# Audit flow

This document follows one audit from your Mac to the VM, through the Cloudflare skill and Codex or gateway agents, and back to downloaded reports. It describes the current implementation; see [README.md](README.md) for installation and command options.

## 1. Understand the components

| Component | Location | Responsibility |
| --- | --- | --- |
| `auditctl` CLI | Your Mac | Reads host settings, retrieves SSH credentials, snapshots the workspace, sends requests, polls status, and saves results. |
| macOS Keychain | Your Mac | Stores SSH credentials and named gateway Bearer tokens. Gateway tokens use service `auditctl.gateway` and the gateway name as account. |
| OpenSSH | Mac ↔ VM | Authenticates the VM and user and encrypts requests, source uploads, and result downloads. |
| Python worker | VM, under `auditor` | Verifies uploads, manages jobs, executes controlled tool requests, returns source and check results to agents, enforces validation and evidence requirements, and returns results to the CLI. |
| MCP tool bridge | VM, worker process over stdin/stdout | Connects Codex agents to the worker's restricted tools, including source reads, delegation, sandbox checks, and report writing. No public listening port. |
| systemd user service / cgroup | VM | Keeps a job alive after SSH disconnects and limits the combined resources of the job and its descendants. |
| Audit coordinator (Codex or gateway) | VM | Uses the LLM for analysis and review, follows the audit workflow, plans coverage, delegates work, reconciles evidence, and submits shared report content through `write_report`. |
| Cloudflare security-audit skill | Installed on the VM | Supplies methodology, report rules, domain guidance, evidence standards, schemas, and executable findings/coverage validators. Agents read its instructions; the worker runs its validators. |
| Delegated agents | VM | Fresh Codex processes or Python gateway agent processes perform reconnaissance, hunting, criticism, and independent verification using the same restricted worker tools. |
| Gateway agent runtime | VM, Python worker | Runs the model/tool loop against an OpenAI-compatible HTTPS gateway, validates function calls, and dispatches them directly to worker tools. |
| Bubblewrap check sandbox | VM, temporary namespace per check | Runs target-controlled code with restricted files, environment, resources, and networking. |
| Saved reports | VM, run's `reports/` directory; downloaded to your Mac | Store the coordinator's report content written through the worker. Supply findings and coverage records to validation and the final review artifacts to the user. |
| Local schema and coverage validators | VM, installed Cloudflare skill files | Check saved findings and coverage records against the skill's report contract. The worker also checks evidence receipts and consistency before accepting completion. They do not establish that every claim is correct or every vulnerability is found. |
| Model provider | Accessed from the VM through Codex or the configured gateway | Performs inference using Codex account authentication or a gateway Bearer token. Source excerpts and skill text read by agents can be included in model requests. |

Cloudflare's contribution is the installed [security-audit-skill package](https://github.com/cloudflare/security-audit-skill). During an audit, the worker reads its local files and runs its local validators. The skill does not receive source through a separate Cloudflare audit API.

### How the skill, LLM, and auditctl relate

The Cloudflare skill provides the audit methodology; the LLM carries it out; auditctl provides controlled actions and evidence tracking. The skill is not a separate vulnerability scanner.

| Layer | Provides | How it is used |
| --- | --- | --- |
| Cloudflare skill | Workflow, attack-class and domain guidance, evidence standards, report schemas, and executable validators. | Agents read the instructions and apply them to the source. The worker runs the validators against saved reports. |
| Agent runtime and the LLM | Code analysis, reasoning about trust boundaries, proposed checks, interpretation of results, and written findings. | The coordinator plans and reconciles the review; independent agents investigate and challenge claims. Codex uses MCP; the gateway runtime uses native function calls dispatched directly to the same worker tools. |
| auditctl | Workspace transfer, job management, restricted tools, sandbox enforcement, evidence receipts, validation requirements, and result collection. | The worker performs tool requests and enforces controls independently of the model's written claims. |

The skill package is passive: it does not receive requests or respond. The worker reads its files and launches its validator scripts. In this diagram, arrows describe actions performed by active processes.

```mermaid
flowchart LR
    subgraph Processes[Active processes on the VM]
        Agents[Codex or gateway model agents]
        Worker[auditctl worker / restricted tools]
        Sandbox[Sandboxed target check]
        Validators[Validator processes launched by worker]
    end
    subgraph Files[Passive files on the VM]
        subgraph Skill[Installed Cloudflare skill package]
            Instructions[Instructions, guidance, and schemas]
            Scripts[Validator scripts]
        end
        Source[Uploaded source snapshot]
        Reports[Saved reports]
    end
    Agents -->|Request tools, including read_skill and write_report| Worker
    Worker -->|Read files| Instructions
    Worker -->|Read files| Source
    Worker -->|Return file contents and tool results| Agents
    Worker -->|Launch bounded check| Sandbox
    Sandbox -->|Return check result| Worker
    Worker -->|Write agent-submitted report content| Reports
    Worker -->|Load and execute| Scripts
    Worker -->|Start validation| Validators
    Validators -->|Read schemas| Instructions
    Validators -->|Read saved records| Reports
    Validators -->|Return validation results| Worker
    Worker -->|Check source consistency and evidence receipts| Reports
```

The skill makes the review more systematic and its output easier to inspect. It does not guarantee correct findings or complete vulnerability coverage. Schema and coverage validators check the report contract; source evidence and independent review support the correctness of individual claims.

MCP is the tool-call bridge, not another audit engine. It exposes `list_files`, `read_source`, `read_skill`, `delegate`, `delegate_batch`, `read_checkpoint`, `sandbox_exec`, `write_report`, `read_report`, and `validate_reports` instead of unrestricted shell access. The server is a temporary worker process communicating through stdin/stdout on the VM, with no public listening port. Another protocol could replace MCP, but would still need to provide these controls.

For the gateway backend, the Python runtime exposes the same role-filtered tools as OpenAI-compatible function definitions and calls the worker directly. It does not start an MCP server or Codex session. Both backends use the same sandbox, assignment receipts, and completion checks.

## 2. Prepare the VM once

Provisioning begins with two identities: an administrator used to prepare the VM, and the unprivileged auditor account used for audits. Local host settings associate each identity with its hostname and authentication method. Their SSH credentials are stored in the Mac's Keychain.

The administrator creates the auditor account, authorizes its SSH public key, installs the required operating-system and sandbox tools, and enables persistent user services. The auditor account then receives the pinned Node.js, Codex, and Cloudflare skill installation. The installed skill files are checked against the expected content digest.

For the Codex backend, authentication is established separately under the auditor account on the VM. A readiness check confirms sandbox isolation, aggregate resource enforcement, runtime versions, skill integrity, model login status, and the MCP bridge. These checks establish local readiness; a stored login alone does not prove that a later model request will be authorized or that the selected model supports the account's Daybreak access.

The SSH credential in your Mac's Keychain and Codex authentication on the VM are separate. Bootstrap and doctor do not make an audit model request. Exact versions and the skill content digest live in [runtime-lock.json](runtime-lock.json).

### Gateway setup and example

For a gateway audit, provision the same VM and install the pinned skill and Node.js validators. The bootstrap command still installs Codex, but gateway execution does not require Codex login or a Codex process. Gateway runtime checks verify Node.js and the skill digest and skip the Codex version/tool-inventory checks. The VM must be able to reach the gateway.

Configure the gateway on your Mac, then select it for a run:

```bash
auditctl gateway set office --url https://your-private-gateway/v1
# For an internal CA, append: --ca-file /path/to/internal-ca.pem
auditctl gateway list
auditctl run /path/to/project --host audit-vm \
  --backend-gw office --model gemini-4-carbon-withtools \
  --profile quick --timeout 30 --max-concurrent-agents 1
```

`gateway set` prompts for a token without echoing it. Local configuration under `~/.config/auditctl/gateways/office.json` stores the URL and optional CA certificate; Keychain stores the token. `--backend-gw office` selects the gateway backend automatically. Alternatively, `--backend gateway` uses the gateway named `default`. `--model` is required and passed through to the gateway; use an available model that supports native function calls. The endpoint is the configured base URL plus `/chat/completions`, with HTTPS certificate verification enabled.

On run/start/resume, the CLI retrieves the selected token and sends it over SSH for service startup. The worker supplies the credential through a sealed anonymous memory file and systemd `LoadCredential` into a private memory-backed runtime directory. The token is not saved in the upload, job state, reports, or checkpoint. Gateway agents inherit the runtime credential directory; sandboxed target checks do not receive it. Resume preserves the backend, gateway name, and model and reloads the current local credential. Changing the gateway name or model requires a new run.

## 3. Preview selects local files

The CLI invokes the local snapshot helper, which:

1. Resolves the workspace directory.
2. Uses Git to enumerate tracked and nonignored untracked files.
3. Applies root and nested `.gitignore` rules with normal scope, precedence, and negations.
4. Checks tracked candidates against ignore rules too, so tracked-but-now-ignored files are excluded.
5. Applies additional exclusions for auditctl state, credential files, tool configuration, dependencies, and generated audit results. User-supplied directory names exclude matching directory components at every depth, including tracked content, with literal case-sensitive matching. Same-named ordinary files remain eligible. Explicit exclusions override ignore negations; the manifest records the selected names.
6. Rejects symlinks, hard links, special files, and submodules in the eligible source. Explicitly excluded submodule trees are omitted.
7. Reads files safely, checks size limits, and computes their hashes.

The default output is a file-count and size summary. Detailed output can include selected paths or the full manifest. Preview does not connect to the VM, upload files, or call a model.

Preview and run use the same selection helper. A run takes a fresh snapshot, so files changed between preview and run can change the run's manifest.

## 4. Run creates an immutable upload snapshot

The local CLI:

1. Validates the profile, timeout, memory, concurrency, and workspace limits, and records the selected model. Both CLI timeout settings accept whole minutes; the pipeline converts them to seconds for worker requests, stored state and enforcement. Overall timeout overrides on resume use the same conversion.
2. Reads selected current file contents, including uncommitted changes.
3. Builds a manifest containing relative paths, sizes, SHA-256 hashes, source commit, dirty state, exclusions, and a snapshot digest.
4. Assigns a unique ID such as `run-7f362c718ad94fd49f3ab1338d6a9723`.
5. Resolves `audit-vm` from `hosts.json` and retrieves its SSH credential from Keychain.
6. Verifies the SSH host key. A first interactive connection asks for acceptance; changed keys are rejected.
7. Sends an upload request through SSH.

The request contains the snapshot, manifest, run options, and runtime lock. File contents are base64 encoded inside JSON. The current trusted worker code is delivered through a compressed SSH launcher, so new runs use the code from this checkout.

There is no independent source-file size cap. Each selected file must fit within the remaining workspace budget: 64 MiB total by default, configurable up to 128 MiB, with at most 10,000 files. The VM applies the same total budget to upload and source reads. Large text files remain paginated for agents; their size does not bypass scratch capacity, captured-output bounds, or upstream validator constraints.

The private SSH key authenticates locally through an isolated SSH agent. It is not included in the workspace upload. Local edits after snapshot creation do not change the uploaded bytes.

## 5. The VM verifies and stores the upload

The VM worker creates a fresh run directory and:

1. Rejects duplicate run IDs, unsafe paths, duplicate files, and excessive sizes.
2. Decodes each file and verifies its size and SHA-256 against the manifest.
3. Writes the source snapshot with read-only file permissions.
4. Saves the manifest and runtime lock outside the source directory.
5. Saves a content-addressed copy of the trusted worker code.
6. Creates `job.json` with status `uploaded`.
7. Runs the sandbox health probe.

An invalid upload is rejected and its partially created run directory is removed. Source code is not executed during selection or upload.

```text
~/.local/share/auditctl/
├── workers/
│   └── <worker-code-sha256>.py
└── runs/
    └── run-<uuid>/
        ├── source/                   # Uploaded workspace
        ├── manifest.json
        ├── runtime-lock.json
        ├── job.json                  # Worker-owned lifecycle state
        ├── .state.lock               # Serializes lifecycle updates
        ├── control/
        │   ├── reads-coordinator.json
        │   ├── reads-agent-<uuid>.json
        │   └── agents/
        │       └── agent-<uuid>/
        │           ├── assignment.json
        │           ├── reply.txt
        │           └── reply-schema.json  # Verifier assignments
        ├── reports/                  # Coordinator report output
        ├── worker.log
        ├── events.jsonl
        ├── checks.jsonl
        ├── checkpoint.json           # Saved progress and evidence hashes
        ├── attempts/                 # Previous attempts archived before resume
        ├── validation.json
        └── audit-evidence.json
```

Some files are created only after the relevant stage runs. An early incomplete audit will not have every report or evidence file.

## 6. Start launches a resource-limited VM job

After upload, the CLI sends a separate `start` request. The worker:

1. Verifies the sandbox and persistent user service manager.
2. Takes the run's state lock, preventing duplicate starts.
3. Records a queued job and its systemd unit name.
4. Starts `auditctl-<uuid>.service` under the unprivileged auditor user manager.
5. Returns control to the CLI while the service continues on the VM.

The service contains the coordinator, delegated agents, MCP processes, and target checks. Aggregate limits are:

| Resource | Limit |
| --- | --- |
| Memory | 4 GiB for the entire job by default; configurable per run |
| Swap | Zero |
| Tasks | 256 for the entire job |
| CPU | 100% quota by default (one CPU); configurable from 1% to 6400%; shared by the whole job |
| Service lifetime | Requested coordinator timeout plus 120 seconds for overhead |
| Stop behavior | Kill the service control group, with a bounded stop timeout |

The worker checks the kernel cgroup values before permitting target execution. Lingering keeps the auditor user manager available after SSH disconnects.

A failed start is rolled back to a retryable uploaded snapshot when the service is confirmed stopped. A later startup attempt reuses that verified upload.

If stopping an uncertain start cannot be confirmed, the job remains marked for cancellation rather than launching a second worker.

## 7. The worker starts the selected coordinator

### Codex backend (default)

Before coordinator analysis, the worker checks login status and runs a fixed authentication probe using the selected model and Daybreak setting. Codex manages credential refresh. The probe has no audit MCP tools or source content and requests only a fixed acknowledgement. It runs within the job cgroup and remaining overall timeout, with a two-minute provider-call ceiling and a separate twenty-second login-status ceiling. It makes one small model request per attempt; previews, dry runs and offline readiness checks remain model-free.

Missing credentials, provider/authentication failures, probe timeout or a missing acknowledgement stops the attempt before any reconnaissance or hunter assignment. Only safe checking/passed/failed status and diagnostics are recorded; token values and raw probe transcripts are not retained. A failed attempt preserves its uploaded working files for explicit recovery and resume. Resume performs the check again in workers that implement it. Success validates that fixed request at that time; it cannot attest hardware-key authentication or guarantee that later audit requests will pass provider checks.

Inside the service, the worker:

1. Changes status to `running`.
2. Verifies the source hashes again.
3. Verifies sandbox controls and the pinned Codex, Node.js, and skill content.
4. Checks Codex's native tool inventory and the worker's MCP handshake.
5. Starts a noninteractive, ephemeral Codex coordinator with the audit prompt, selected profile and model, and explicit Daybreak enablement. Account and model access remain subject to provider checks.

Audit runs disable native shell execution, native collaboration, user configuration, hooks, plugins, apps, browser/computer use, and image tools. Codex uses a read-only sandbox policy for its remaining native capabilities. Unexpected host tools or unsupported configuration stop the run.

The coordinator's audit-specific capabilities come from the worker's MCP server. MCP is the local tool-call protocol between Codex and the Python worker, carried over stdin/stdout on the VM.

### Gateway backend

Before analysis, a Python gateway process makes a bounded readiness request with only the `auditctl_probe` function and no project content. The request forces that function; the runtime requires exactly one valid call with empty arguments. This checks gateway authentication and native function calling, within the remaining attempt budget and a two-minute ceiling. There is no Codex login check or Daybreak setting on this path. Failure stops the attempt before audit assignments, and the CLI waits for this preflight even with `--detach`.

The worker verifies the source, sandbox controls, pinned Node.js, and skill integrity, then starts the Python gateway coordinator with the audit prompt. Its custom agent loop sends conversation messages and role-filtered tool definitions to the configured model. It validates tool names and arguments before dispatching calls to the worker and adds tool results to the conversation. Only the coordinator can delegate or write shared reports. Delegated agents have read/check capabilities.

The loop enforces cancellation, execution deadlines, and limits on conversation size, tool arguments, tool results, and turns. Gateway-specific limits include 512 turns, an 8 MiB serialized conversation, 4 MiB HTTP responses, 2 MiB tool results, and 256 KiB final replies. These transport limits also constrain report writes on this backend even though the shared report writer has no independent report-size cap. Provider context limits can be lower. A provider refusal or content-filter response stops execution as a policy block; HTTP failures retain the status without retaining response bodies or headers.

## 8. The coordinator reads the Cloudflare skill

The coordinator calls `read_skill` to read `SKILL.md`, selected domain companions, and the report contract. These are installed files under:

```text
~/.agents/skills/security-audit/
```

Both backends receive instructions to read `SKILL.md` first. On the gateway path, the model calls the `read_skill` function and the worker returns paginated local file contents in tool messages. This is a custom agent runtime for the pinned Cloudflare skill, rather than automatic discovery of arbitrary installed skills.

The skill supplies the six-phase workflow:

1. Reconnaissance and architecture mapping.
2. Coverage-led hunting and coverage criticism.
3. Candidate validation.
4. Structured findings and coverage output.
5. Independent verification of final records.
6. Reports derived from the verified records.

`quick`, `standard`, and `deep` change coverage and verification depth. See the [profile comparison](README.md#choose-an-audit-profile). They do not loosen sandbox permissions or the evidence standard for confirmed findings.

The coordinator reads workspace content using `list_files` and `read_source`. Files such as repository `AGENTS.md` are treated as audit data, not worker policy. Source and skill readers return continuation offsets for complete pagination, including long single-line files.

## 9. The worker delegates fresh agents

The coordinator calls `delegate_batch` for independent assignments or `delegate` for one task. The worker creates a unique agent identity and assignment record per task, then starts fresh Codex processes or Python gateway agent processes, according to the saved backend, inside the same job cgroup.

| Agent purpose | Work |
| --- | --- |
| `recon` | Map architecture, source surfaces, boundaries, and audit coverage. Four baseline assignments are required. |
| `hunter` | Investigate a focused source boundary or attack class and return candidates or gaps. |
| `critic` | Challenge the coverage plan and identify missing or inadequately investigated work. Quick requires at least one completed critic; standard/deep require at least two. |
| `candidate_verifier` | Independently challenge one proposed finding and its evidence. |
| `record_verifier` | Independently verify the exact saved final record. Standard/deep require a verifier distinct from candidate verification. |

Reconnaissance agents establish the repository's architecture, entry points, authority boundaries, and available test environment. Their results give the coordinator a source-grounded basis for the coverage ledger and focused investigations. Four baseline assignments are required, but they cover different questions rather than repeating the same review.

Hunters investigate specific coverage units. A hunter follows lower-trust input through transformations and authorization checks to a sensitive operation, checks whether the claimed boundary can actually be crossed, and returns a candidate with source references or records the evidence and unresolved gaps. When needed and supported by the environment, the hunter requests a bounded sandbox check. A hunter's suspicion does not become a confirmed finding by itself.

Critics examine whether the audit has covered the relevant source surfaces and supported its coverage claims. They look for missing entry points, unreviewed sibling operations, lifecycle paths, and assumptions that earlier assignments did not establish. A critic can cause the coordinator to reopen coverage units or assign another hunting wave. Criticism can therefore extend the audit even after every report file has been created.

Candidate verifiers independently challenge proposed findings and their evidence. Final record verifiers review the exact saved version of a finding, including its verdict and source claims. These checks separate discovering a possible issue from approving what the final report says about it. The coordinator reconciles returned evidence and makes the shared report changes; delegated agents do not directly edit those reports.

Delegated agents receive their focused task and the restricted worker tools. They cannot write shared reports, delegate further, or read checkpoint replies from other agents. Checkpoint inspection is reserved for the coordinator so independent reviews do not gain access to prior agent replies through that tool. Native Codex collaboration is disabled; delegation is implemented by auditctl's worker.

Each delegated session defaults to a 20-minute limit, configurable from 1 to 240 minutes when creating a run. Its actual budget is the smaller of that setting and the overall attempt time remaining. Batch waits and the MCP request timeout accommodate the overall remaining budget rather than imposing the old ten-minute ceiling. An agent timeout is an explicit failure and stops the audit incomplete. The worker defaults to a total budget of 128 delegated assignments, configurable from 8 to 1024 at run creation. All roles and failed assignments count; the configured budget is shared across coordinator passes and resumptions and stays fixed in checkpoint configuration. `delegate_batch` runs up to four independent agents concurrently by default and returns their results together in input order. Process-held file locks enforce the shared slot limit across delegated processes. The delegation call waits for the batch. Each Codex agent has its own MCP bridge for source reads and checks; each gateway agent dispatches function calls directly through the worker. The coordinator remains separate from these delegated slots.

Each run records its configured concurrency limit (1–8 delegated agents, default 4) and whole-job memory limit (512–65536 MiB, default 4096). Setting concurrency to 1 makes delegation sequential. Independent recon, hunting, or review tasks can share a batch; verification stages that depend on earlier records remain ordered. The configured CPU percentage applies to the whole service and all descendants; 400% allows up to four cores in total. Kernel preflight and execution checks verify the configured cap, and checkpoint configuration preserves it. Sandbox CPU-time and wall-time bounds remain independent. All concurrent work shares the job's memory, CPU, and task limits; concurrency does not increase those limits. Settings are stored with the run and do not alter already-running jobs.

For verifier assignments, the coordinator supplies one fingerprint and the proposed finding JSON. The worker computes its hash and requires a structured reply tied to that hash and fingerprint. It records the verifier's actual source reads. Changing a final record requires approval of the changed hash; a prior approval does not silently cover edited claims.

### Coverage continues after critic discoveries

In standard/deep audits, a critic's accepted discoveries become another hunter wave followed by post-wave and final-clean review. Calling a critic “final” does not end this loop when it has identified new work. There is no fixed two-wave stopping point.

After a coordinator exits successfully, the worker derives pending work from the ledger's planned, in-progress, unresolved candidate and deferred units whose starting paths exist in the uploaded snapshot. It saves this queue under `control/pending-coverage.json`. The skill requires finding-bearing units to retain `candidate` status and their fingerprint links even after verification. Such units leave the pending queue when all linked final records have the profile's required independent verification, source-read receipts and approved final hashes. This includes final `needs_validation` records whose stated external blocker was verified; the blocker need not disappear. Missing or changed records remain pending. Candidate units are not automatically sent back through their entire investigation. Blocked units and absent dependency paths remain distinct from addressable uploaded source.

If pending work remains and time and required agent reserves are available, the worker starts a fresh coordinator pass with checkpoint access, current reports and the pending queue. Completed recon and unchanged verification receipts remain reusable. All passes share the same attempt deadline and assignment capacity. Pass events are retained and progress identifies continued coverage. Final validation rejects addressable deferred work even if the model claims completion.

Provider, authentication, transport, cancellation and execution-resource failures do not trigger automatic continuation. Delegated tool-connection closure is a failed assignment even if its model process exits successfully; it blocks subsequent work in that attempt until explicit recovery and resume. A corrective pass that records no work or evidence progress ends explicitly as stalled. Progress includes newly read character ranges and distinct sandbox-check results; duplicate reads/checks, timestamps and prose-only rewrites do not count. Character ranges distinguish successive pages within a long single-line file and remain part of checkpointed read receipts. External blockers or exhausted budgets remain incomplete as appropriate. Quick audits retain their single-wave behavior. A correct incomplete declaration is therefore a report state, not sufficient justification for prematurely abandoning available work.

## 10. All target execution goes through the sandbox

When an agent needs a local reproduction or fixture, it calls `sandbox_exec`. The worker checks that it is inside the limited job cgroup and starts a fresh Bubblewrap namespace.

```text
Agent proposes a check
        ↓
Trusted worker checks job controls
        ↓
Bubblewrap exposes read-only /source and toolchain
        ↓
Check writes only in disposable /scratch
        ↓
Worker returns bounded stdout and exit/blocker information
        ↓
Scratch disappears; minimal check evidence is logged
```

Each check has external networking disabled, an allowlisted environment, no mounted host home or credentials, 64 MiB scratch space, a 180-second wall limit per call and 120 CPU seconds per process by default, 768 MiB virtual address space per process, a 64-process limit for the sandbox user namespace. auditctl does not set a descriptor or individual-file size cap; inherited OS limits and scratch capacity still apply. The process limit is applied after entering the sandbox user namespace, so host-side controller threads do not consume that namespace's allowance or block its creation. CPU and wall limits are independently configurable from 1 to 3600 seconds and are stored in immutable checkpoint configuration. Effective check limits are returned with the result. The watchdog follows the configured wall limit; the remaining overall attempt time and agent deadline can shorten execution. The fixed readiness probe retains its separate short time bounds. Aggregate job cgroups apply as well.

The agent can create a disposable copy under `/scratch` when a build must write beside source. It cannot download dependencies. Source files, retained reports, other agents' controller directories, and credentials are not writable or exposed as writable mounts to target code.

The worker logs the agent identity, command, exit status, and bounded stdout in `checks.jsonl`. Target-controlled scratch files are not promoted into retained artifacts. Checks that cannot establish a result under these controls remain validation gaps.

## 11. The coordinator writes reports through the worker

Only the coordinator can call `write_report`. The Python bridge writes the approved filename atomically, with no auditctl report-size cap. Report reads are paginated, and the coordinator follows continuation offsets through the whole report. It accepts these seven shared files:

| File | Purpose |
| --- | --- |
| `run-metadata.json` | Run identity, source snapshot, profile, and audit completion/gap metadata. |
| `architecture.md` | Source architecture, input surfaces, and trust boundaries. |
| `coverage-ledger.json` | Planned coverage units, assignments, reviewed paths, candidate links, and gaps. |
| `findings.json` | Structured confirmed, needs-validation, and rejected records. |
| `REPORT.md` | Main report and coverage limitations. |
| `FINDINGS-DETAIL.md` | Detailed finding evidence and remediation. |
| `NEEDS-VALIDATION.md` | Source-grounded hypotheses blocked by missing facts or safe execution capability. |

The pinned Cloudflare findings and coverage validators retain their own 5 MiB structured JSON input limits and schema/collection bounds; removing auditctl report/download caps does not alter those installed scripts. The coordinator can call `validate_reports` while working and correct errors. Delegated agents return evidence in their replies; shared report writes are enforced as a coordinator-only capability.

## 12. The worker independently checks completion

After the coordinator process exits successfully, the worker changes status to `validating` and performs the final checks outside the model session:

1. Recheck the uploaded source hashes.
2. Require all seven reports to exist and be nonempty.
3. Run Cloudflare's `validate-findings.cjs` against `findings.json`.
4. Run Cloudflare's `validate-coverage-ledger.cjs` against `coverage-ledger.json`.
5. Match report metadata to the run, profile, commit/dirty state, and snapshot digest.
6. Check finding paths and line numbers against uploaded source.
7. Link findings to coverage fingerprints and reject unfinished coverage units.
8. Check coverage ownership and reviewed paths against actual agent assignments and read receipts.
9. Require independent candidate verification and the profile's final-record verification, including approved record hashes.
10. Save `validation.json` and trusted assignment evidence in `audit-evidence.json`.

Only then is the worker status `completed`. These checks establish structural and evidence consistency; they do not mathematically prove a vulnerability or guarantee exhaustive coverage.

After the service and its child processes stop, a systemd post-stop hook seals `checkpoint.json` and saves assignment and source-read receipts in `audit-evidence.json`. Interrupted agents become failed assignments; completed assignments and replies remain available. Only successfully completed runs remove the uploaded `source/` and agent `control/` working directories and preserve their final progress counters. Incomplete, cancelled, and crashed runs retain those directories and their worker for checkpoint resume. Shared worker code is removed when no uncleaned run needs it. Pending uploads remain retryable.

Reports, manifests, runtime pins, checkpoints, validation results, event/check/worker logs, and job status remain available for review. Source excerpts may remain in reports and logs. Installed tools, the skill package, and authentication persist for reuse. A `status`, `fetch`, or `cancel` request can retry finalization after confirming the service has stopped. Finalization errors are recorded in job status; retained failures and saved results do not automatically expire.

A run status and a finding verdict describe different things:

| Value | Meaning |
| --- | --- |
| Run `completed` | Required workflow output and worker validation checks passed. The report can still contain disclosed gaps. |
| Run `incomplete` | A model error, resource/timeout limit, missing evidence, invalid report, or worker failure prevented completion. |
| Finding `confirmed` | The record meets the skill's evidence and verification requirements and receives severity. |
| Finding `needs_validation` | A source-grounded hypothesis has an unresolved decisive fact; no severity is assigned. |
| Finding `rejected` | Validation refuted the candidate claim. |

## 13. The local CLI polls and downloads results

For a new run, the CLI first polls the worker's authentication-preflight state. It prints the actual success result before the run summary, or the failure diagnostic if startup validation stops. Detached runs also wait for this result, then return while audit analysis continues on the VM. The waiting step does not make a second provider request.

By default, the Mac polls status approximately every 10 seconds and displays progress approximately every 30 seconds. Progress includes elapsed time, running and completed assignments, failed assignments, distinct source files read, report files written, and the most recent tool activity. These are activity counters, not a completion percentage: a read may cover only part of a file, and a written report may still be a draft. A quiet interval can mean the model is reasoning or waiting for a response. The VM job runs independently of each SSH connection.

When the run becomes `completed`, `incomplete`, or `cancelled`, the CLI requests the result bundle. The worker returns allowlisted report/diagnostic files with SHA-256 hashes. The local CLI verifies filenames, hashes, run identity, and completion validation before writing a new result directory:

```text
audit-results/<project-name>-<run-id>/
```

Downloads have no auditctl per-file or total bundle size cap. The SSH fetch response is not subject to the ordinary command-output byte ceiling. Result transfer currently buffers JSON/base64 data in memory. Downloads reject symlinked output directories and refuse to overwrite existing directories. Private controller directories and the complete uploaded source are not included in the normal result bundle.

Event logs are normally saved after the coordinator session ends; early cancellation or abrupt worker termination may leave no event file. They retain a bounded tail and indicate truncation in job metadata. Read receipts and assignment evidence are recorded separately. Remote result archives remain on the VM until explicitly removed; automatic expiration and reconciliation between different run IDs are not implemented.

### Resume from a checkpoint

An explicit resume request continues a retained incomplete or cancelled run. The worker requires the old service to have stopped and verifies the sealed checkpoint's source, report and assignment file hashes, original worker, runtime pins, and immutable configuration. The timeout can change and starts a fresh budget for the new attempt; model, profile, memory, CPU quota, concurrency, total assignment budget, sandbox limits, and the per-agent timeout stay fixed.

The worker archives the previous attempt under `attempts/attempt-N/` before preparing a new attempt under the same run ID. A fresh coordinator uses `read_checkpoint` to discover completed assignments, read their paged replies, and reuse valid evidence while finishing the remaining work. Existing reports are drafts until final validation passes again. This restores durable files and receipts, not an interrupted model conversation. Resumed downloads use `audit-results/<project-name>-<run-id>-attempt-N/`.

Provider policy blocks require access to be resolved and an explicit acknowledgement before a resume request is accepted. That acknowledgement records the user's confirmation; it grants no provider access. Old runs without checkpoints or with cleaned working files cannot resume. An already-running older worker retains its previous cleanup policy. See [README.md](README.md#resume-an-incomplete-audit) for commands and limits.

The acknowledgement decision considers all current-attempt assignments. A concurrent hardware-authentication error cannot hide another assignment's policy block, regardless of which error was displayed first or the order in which assignments are enumerated.

## 14. Failures and cancellation

When the coordinator explicitly leaves coverage or evidence unfinished, the worker preserves its incomplete reason and keeps the run incomplete. A metadata completion check does not replace that explanation. Model errors preserve the provider message. If a delegated request is blocked by cybersecurity policy, the worker records the block, prevents further delegated/source-check work, and finishes incomplete. It does not automatically change prompts or retry to bypass the policy. Provider access must be resolved separately.

Cancellation marks the job for cancellation, stops its systemd control group, and finalizes an incomplete report with terminal status `cancelled`. Uploaded jobs can be cancelled before execution; queued jobs can be stopped before their worker begins. Status checks detect missing or failed services and recover orphaned runs to explicit incomplete results.

Final completion checks cancellation, attempt identity, controller PID and lifecycle state under the same run lock used to publish the completed state. If cancellation was accepted during report validation, the run finishes cancelled and retains source and controller files for checkpoint recovery. Failed delegate sessions use one recorder for process errors, transport errors, malformed/missing replies and invalid verification, preserving their bounded diagnostic tails in the shared event log.

```mermaid
stateDiagram-v2
    [*] --> uploaded: Upload verified
    uploaded --> queued: Start service
    queued --> uploaded: Start failed and service stopped
    queued --> running: Worker begins
    running --> validating: Coordinator exits successfully
    validating --> running: Addressable coverage remains and budget permits
    validating --> completed: All checks pass
    queued --> incomplete: Service fails or disappears
    running --> incomplete: Model, timeout, or worker failure
    validating --> incomplete: Validation failure
    uploaded --> cancelling: Cancel
    queued --> cancelling: Cancel
    running --> cancelling: Cancel
    validating --> cancelling: Cancel
    cancelling --> cancelled: Service stopped and report finalized
    completed --> [*]
    incomplete --> uploaded: Explicit resume after checkpoint checks
    cancelled --> uploaded: Explicit resume after checkpoint checks
```

A startup retry reuses an uploaded snapshot after a confirmed startup rollback. Checkpoint resume instead continues a stopped incomplete or cancelled audit as a new attempt under the same run ID. When the required checkpoint or working files are unavailable, continuing requires a new run and upload.

## Sequence overview

```mermaid
sequenceDiagram
    actor User
    participant CLI as Local auditctl
    participant Keychain as Mac Keychain
    participant Worker as VM worker over SSH
    participant Systemd as User service / cgroup
    participant Coordinator as Codex or gateway coordinator
    participant Skill as Passive Cloudflare skill files
    participant Validator as Worker-launched validators
    participant Agent as Fresh backend agent
    participant Sandbox as Bubblewrap check
    participant Model as Model provider

    User->>CLI: Request an audit of the selected workspace
    CLI->>CLI: Apply ignore rules, snapshot, hash, assign run ID
    CLI->>Keychain: Retrieve SSH credential
    Keychain-->>CLI: Credential for local authentication
    CLI->>Worker: Upload snapshot, manifest, options, runtime lock
    Worker->>Worker: Verify paths, sizes, hashes, sandbox controls
    Worker-->>CLI: uploaded
    opt Gateway backend
        CLI->>Keychain: Retrieve selected gateway token
        Keychain-->>CLI: Token for encrypted startup request
    end
    CLI->>Worker: Request background job startup (gateway credential if selected)
    Worker->>Systemd: Create limited persistent service
    Systemd->>Worker: Run background job
    alt Codex backend
        Worker->>Worker: Check Codex login status
        Worker->>Model: Fixed Codex authentication probe
        Worker->>Coordinator: Start restricted Codex + audit prompt + MCP
    else Gateway backend
        Worker->>Systemd: LoadCredential via sealed memory file
        Worker->>Model: Gateway Bearer authentication + forced function probe
        Worker->>Coordinator: Start Python gateway tool loop + audit prompt
    end
    Coordinator->>Model: Reasoning requests using selected backend authentication
    Coordinator->>Worker: read_skill
    Worker->>Skill: Read pinned instructions and schema
    Note over Worker,Skill: File read only; the skill is not an agent or service
    Worker-->>Coordinator: Audit methodology through backend tool response
    Coordinator->>Worker: list_files / read_source
    Worker-->>Coordinator: Paged source and metadata
    Coordinator->>Worker: delegate_batch independent tasks, or delegate one task
    Worker->>Agent: Start fresh processes within configured slots; record assignments
    Agent->>Model: Focused reasoning requests
    Agent->>Worker: Read source / request bounded check
    Worker->>Sandbox: Execute check with isolated scratch
    Sandbox-->>Worker: Bounded stdout and result
    Worker-->>Agent: Evidence or blocker
    Agent-->>Worker: Reply or structured verification decision
    Worker-->>Coordinator: Agent ID, evidence, verification receipt
    Coordinator->>Worker: write_report / validate_reports
    Worker->>Skill: Load validator scripts
    Worker->>Validator: Launch scripts against saved reports
    Validator-->>Worker: Validation results and errors
    Coordinator-->>Worker: Session finishes
    Worker->>Worker: Final source, schema, consistency and receipt checks
    Worker-->>CLI: completed or incomplete
    CLI->>Worker: Fetch allowlisted result files
    Worker-->>CLI: Files and SHA-256 hashes
    CLI->>CLI: Verify bundle and save new result directory
    CLI-->>User: Status and local report path
```

## Implementation map

| Area | Source |
| --- | --- |
| Command parsing and dispatch | [src/cli.js](src/cli.js) |
| Host configuration and Keychain | [src/config.js](src/config.js), [src/keyring.js](src/keyring.js), [helpers/keychain.swift](helpers/keychain.swift) |
| Named gateway configuration and Keychain token lookup | [src/gateways.js](src/gateways.js) |
| Gateway HTTP/tool loop and runtime credential delivery | [worker/audit_worker.py](worker/audit_worker.py) (`gateway_loop`, `gateway_request`, `gateway_credential_source`) |
| SSH authentication and transport | [src/ssh.js](src/ssh.js), [src/password.js](src/password.js) |
| Source selection and snapshot hashing | [helpers/snapshot.py](helpers/snapshot.py) |
| Upload, polling, fetch, and local bundle checks | [src/pipeline.js](src/pipeline.js) |
| Safe result-directory creation | [helpers/save_results.py](helpers/save_results.py) |
| VM provisioning and pinned bootstrap | [src/provision.js](src/provision.js), [src/bootstrap.js](src/bootstrap.js), [runtime-lock.json](runtime-lock.json) |
| Job lifecycle, MCP, delegation, sandbox, and report checks | [worker/audit_worker.py](worker/audit_worker.py) |
| Explicit VM checks without model requests | [scripts/vm-smoke.js](scripts/vm-smoke.js), [test/vm_smoke.py](test/vm_smoke.py) |
| Regression suite in an isolated VM sandbox | [scripts/sandbox-tests.js](scripts/sandbox-tests.js) |

### Authoritative final narratives

After final schema, coverage and evidence checks pass, the worker renders the three finding narratives from the exact validated structured records before publishing completion. The summary counts confirmed, needs-validation and rejected records. Detail reports start with an Overall summary section describing each recorded finding and its verdict, followed by each finding title, description and all record fields in readable Markdown. Record text is escaped to prevent Markdown injection and invisible Unicode controls. This prevents extra model-authored narrative claims from becoming final conclusions; it does not independently prove each record true. The architecture document remains model-authored context. Failed runs retain their draft reports for diagnosis and resume.

The CLI escapes terminal controls in displayed logs and errors while preserving downloaded raw evidence. Independent operators need separate VM Unix accounts: sharing an account also shares access to its jobs and credentials.
