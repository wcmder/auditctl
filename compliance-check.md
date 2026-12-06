# Complete workspace compliance check

## Report presentation update — December 6, 2026

Final finding reports now use readable Markdown instead of JSON blocks. They begin with an overall result summary; each finding starts with its title and description, followed by labeled detail fields. Nested evidence, remediation and other fields remain available. Reports still derive from validated records, escape embedded Markdown and invisible controls, and leave findings.json unchanged. All 40 sandbox regression groups passed, including the narrative-rendering regression. The December 5 description of literal JSON blocks below is historical and is superseded by this presentation update.

## Focused remediation — December 5, 2026

The supplied self-audit reported no confirmed vulnerabilities. This follow-up hardens specific suspected paths and repairs the previously acknowledged C-07 reliability bug; it is not a new full compliance certification.

- **Narrative provenance:** after final validation succeeds, the worker regenerates REPORT.md, FINDINGS-DETAIL.md and NEEDS-VALIDATION.md from validated findings.json under the finalization lock. Every record field is retained as literal escaped JSON; model-written draft conclusions cannot persist as final narrative conclusions. Structured claims still depend on evidence and independent agent review. architecture.md remains model-authored context. Failed runs retain drafts.
- **Terminal display:** local CLI log, error, progress and result presentation escapes ANSI/control and bidirectional display characters. Raw evidence downloads remain unchanged. Trusted final-result colors are applied after escaping; interactive SSH output remains managed by SSH.
- **C-07 repaired:** the client reads and syntax-checks one control payload per invocation and caches it across requests. Later local edits cannot replace that payload. Separate invocations intentionally load current code; VM service workers remain pinned.
- **Account boundary:** documented that shared VM Unix accounts share job authority. Independent operators require separate accounts.
- **Still needs validation:** native macOS Keychain ACL behavior for pre-existing items and unrelated local-process access to the password socket. No credential ACL migration or unverified peer-identity claim was introduced.

Verification: all **40 Node test groups** passed in the VM test sandbox, including the Python regressions. The model-free VM integration suite passed resource enforcement, concurrency, final report rendering, continuation, cancellation during final validation, checkpoint/resume, retention and cleanup. No model requests were made. A first integration run exposed invalid placeholder findings in the trusted fixture; it was corrected to valid empty JSON and now asserts generated report output. Static whitespace checks passed.

The older review below describes its historical source inventory and findings; this remediation supersedes its open C-07 status.

## Latest review — resource and agent-budget changes

Reviewed December 5, 2026 against all twelve groups in [structure.md](structure.md).

**Result: no additional defect found in the new CPU quota, sandbox CPU/wall settings or total-agent budget. C-04/C-05/C-06 remain fixed under the current regressions. One previously acknowledged operational gap, C-07 below, remains open, so this is not an unconditional clean-compliance claim.**

### Current source and scope

- Commit: `7388a3b07e618980dc4afa37a29b71f19a4d9f25`; worktree clean when this review began. Source review included the changes since the earlier `7bc61e1` baseline and their effects on upload, execution, prompts, checkpoints and resume.
- Code inventory: **33 files** — `src/` 12, `helpers/` 4, `worker/` 1, `scripts/` 2, `test/` 14 — plus package/runtime configuration, ignore rules, dummy host configuration and documentation contracts.
- Code SHA-256: `a2352a46de9fc8e268abee49a36a569bb235418eed2131d390da0908c39aeb55`. Algorithm: sorted relative `.js`, `.py`, `.swift` paths in those five directories; hash path, NUL, file bytes, NUL for each. Generated caches excluded.
- This review changed only the compliance report. No source fixes, user-run resumptions, checkpoint migrations, credential changes, runtime upgrades or live model requests were performed.

### New-setting checks

| Setting | Contract checked | Verification |
| --- | --- | --- |
| Whole-job CPU | Default 100%; integer 1–6400; aggregate across coordinator, agents, MCP and checks | CLI and VM validation; configured systemd quota; fail-closed cgroup checks; real default 100% and custom 200% kernel values; checkpoint binding and preserved resume setting. |
| Sandbox CPU | Default 120 CPU seconds per process; integer 1–3600 seconds | Local/upload validation, command construction and agent instructions; real fixture kernel CPU-limit check and process termination using a short two-second override. |
| Sandbox wall time | Default 180 seconds per check; integer 1–3600 seconds | Local/upload validation; configured timeout and outer watchdog; remaining overall budget clamps execution; real check stopped with a one-second override; unit fixture confirms a 300-second configuration receives a 305-second watchdog rather than the former 35-second ceiling. |
| Total agents | Default 128; integer 8–1024; separate from concurrent slots | Atomic assignment counting across attempts; former 64 boundary no longer blocks a new 128-budget run; unit rejection at 128 and custom caps; real service launched eight fixed delegates under an eight-assignment budget and rejected a ninth. |
| Resume compatibility | Resource settings and total capacity stay fixed; overall timeout may change | Sealed configuration includes CPU, sandbox CPU/wall and agent budget; tampering rejected; legitimate resume preserves settings; older missing-budget jobs retain the 64 fallback. |
| Time units | Overall/agent flags use minutes; sandbox flags explicitly use seconds | Help, README, conversion tests and worker second-based fields agree. |

The new controls do not remove the existing memory, swap, task, network, mount, environment, scratch or source-integrity boundaries. Trusted readiness checks retain their separate short policy. Agent and overall execution deadlines can shorten a sandbox call. More CPU or assignment capacity does not guarantee faster remote inference or provider startup.

### C-07 — P2: local worker edits can still interrupt polling

Source: [remoteRequest](src/pipeline.js#L61).

Every status/fetch/control request rereads the local Python worker file and sends its current bytes to the VM. That control payload is not frozen for the lifetime of the foreground CLI and is not parsed locally before SSH execution. A partial or syntactically invalid edit can therefore terminate local polling, as shown by the previously reported Python quoting traceback. This remains present in the reviewed source.

The VM audit service itself uses its pinned worker and can continue independently. This issue concerns reliability of the local control/polling path, not evidence that the running VM worker was replaced or that uploaded source changed.

Recommended correction: load and syntax-check one control payload per CLI invocation, reuse it for subsequent requests, and preserve the run ID/reconnection diagnostic on transport failure. Add a fixture showing that later local edits cannot change an already-running CLI's control payload. A separate new invocation should intentionally load the newly validated version. Do not silently migrate the VM service's pinned worker.

Status: **open; previously acknowledged, not repaired by the new limit flags.** This is an operational reliability and regression-coverage gap, not a newly demonstrated security-boundary bypass. No live user run was disrupted to reproduce it in this review.

### All-rule coverage

| Group | Current assessment |
| --- | --- |
| 1. Ownership | No additional issue found; local validation/presentation and VM enforcement remain in their owning layers. |
| 2. Repository/configuration | No added dependency or sibling-runtime coupling; new flags, defaults and rejected ranges agree across CLI and worker. |
| 3. Credentials/connections | Existing dummy-fixture checks passed; authentication remains a fixed provider probe with no target/tools, not a hardware-key attestation. Actual native Keychain error-path testing remains excluded. |
| 4. Selection/upload | Existing ignore/exclusion, safe-file, hash, immutable-snapshot and duplicate/bound regressions passed; new settings are validated before job publication. |
| 5. Model/skill/tools | Explicit model/Daybreak, restricted inventory, coordinator-only tools and common failed-session recorder checked; current tests retain the C-05/C-06 corrections. |
| 6. Coordination/evidence | Configured budget used by assignment enforcement, model instructions and continuation reserves; concurrency remains separate. Existing evidence, candidate, progress and minute-conversion regressions passed. |
| 7. Sandbox/resources | Real default/custom CPU enforcement and CPU/wall termination fixtures passed. Environment/mount/network/scratch/process controls remain unchanged. |
| 8. Lifecycle/concurrency | C-04 unit and real-service retention regressions passed. Persistent VM execution remains independent of SSH; local polling reliability is qualified by C-07. |
| 9. Reports/completion | Schema, source, independent-verification, verified-candidate and large-artifact regressions passed; no model-semantic or exhaustive-coverage guarantee is inferred. |
| 10. Checkpoint/cleanup | New fields bound into immutable configuration; rejection/preservation and existing archive, cancellation, retention, cleanup and pruning fixtures passed. |
| 11. Runtime/testing | Offline runtime pins and inventory passed; tests made no model calls. C-07 still lacks the described stability fix and regression. |
| 12. Documentation | Defaults, ranges, units, resume restrictions and workflow descriptions reviewed; local links/fences and command-free flow document passed static checks. Live model availability was not revalidated. |

### Executed evidence and qualifications

- **38 Node test groups passed**, including the expanded Python regression suite, with zero failures.
- Real VM fixtures passed: four-way concurrency; total-budget enforcement; default/custom CPU and memory; sandbox CPU/wall termination; namespace/process and scratch controls; cancellation during final validation; failed-service recovery; fetch/retention; resume; normal cleanup; and three-pass coverage continuation.
- Offline readiness passed: sandbox controls, pinned Node `24.22.3`, Codex `0.172.0`, pinned skill digest/revision, restricted native tools and all ten expected MCP tools. Login-status success does not prove future Daybreak authorization.
- Python AST parsing, code inventory, tracked-sensitive-path checks, documentation links/fences, command-free flow document and whitespace checks passed. Test execution used the isolated regression sandbox or fixed trusted VM fixtures with no model requests.
- Root provisioning, exhaustive native macOS Keychain behavior, live provider entitlement/routing, hardware-key eligibility and real model-audit completion remain outside this verification. Artifact transfer remains buffered and subject to available memory/disk despite removed application byte caps.

Earlier sections below describe their own reviewed revisions and fixes. Their hashes are not the inventory of this latest revision.

---

## Current review — December 5, 2026

**Updated result: C-04, C-05 and C-06 are fixed and verified.** The initial scan identified three defects despite a passing baseline. Their pre-fix observations remain below for traceability; subsequent remediation is recorded here. This section supersedes earlier conclusions below; historical findings and inventory hashes remain historical.

### Remediation verified

- C-04: completion now checks cancellation, attempt identity, controller PID and validating state while holding the publication lock. Accepted cancellation takes the cancelled path; a stale controller cannot complete a newer attempt. Unit regressions cover both cases. A real VM service fixture confirmed cancellation during final validation preserves source/control and a sealed checkpoint after service stop.
- C-05: process, transport, unreadable/malformed reply and invalid-verification failures now use one recorder. It retains the already-bounded session tail with trusted identity, timing, reason and truncation metadata. Regressions verify missing replies, malformed JSON, invalid verification and exported events.
- C-06: policy errors take precedence after scanning every current-attempt assignment. Regression coverage verifies both enumeration orders, rejection without acknowledgement, successful acknowledged recovery and exclusion of prior-attempt failures. Existing authentication-only recovery coverage still passes.
- Verification: all **38 Node test groups passed**, including the expanded Python suite. Real VM integration checks passed, including `final_validation_cancel_retention`, ordinary cancellation/recovery, checkpoint resume, concurrency, resource controls and cleanup. Parsing, documentation and whitespace checks passed. No live model requests were made.
- Revised 33-file code inventory SHA-256: `842304ea56f4b8e67a13b696476c1859fb9897fe6108a9ce05c939a097dccb23`, using the algorithm below. This identifies the fixed worktree code; the reviewed commit and original inventory below identify the pre-fix baseline.
- Rules and workflow/user documentation were updated. Existing pinned workers and saved checkpoints were not migrated or resumed; new runs receive the fixes.

This is a maintenance-contract review covering all twelve rule groups, with focused execution-safety guidance from the security-audit skill. It is not a full six-phase vulnerability audit or external certification. Priorities below are maintenance priorities, not vulnerability severity ratings.

### Reviewed source and evidence

- Reviewed commit: `7bc61e184c2df20a54cbd06f775208330b0ee480`; worktree clean at the start.
- Code inventory: 33 files — `src/` 12, `helpers/` 4, `worker/` 1, `scripts/` 2, `test/` 14 — plus runtime/package configuration, ignore policy, dummy host settings and documentation contracts.
- Inventory SHA-256: `a8c64c1dacc64c9c2f53fd64f17b901f33e099e8d50d73c8c3905aae7b49d94a`. Algorithm: sorted relative `.js`, `.py`, `.swift` code paths in those directories; hash path, NUL, bytes, NUL for each. Excludes caches and temporary probes.
- During the initial review, production code was unchanged and temporary observation fixtures were removed. The subsequent authorized remediation changes worker code, permanent regressions and documentation as described above.
- Private credentials, real host configuration and retained audit results were not copied into the test sandbox or treated as application source. No model calls, account changes, runtime upgrades or user-run resumptions were performed.

### C-04 — P2: cancellation can be overwritten by final completion

Rules: groups 8–10 require serialized lifecycle transitions, explicit cancellation, and retention of cancelled working files.

Source: [final completion](worker/audit_worker.py#L1505), [cancellation handling](worker/audit_worker.py#L1724), [successful cleanup](worker/audit_worker.py#L1111).

The worker checks cancellation after the coordinator returns but does not recheck it atomically when publishing final completion. A cancellation request recorded while report validation runs can therefore be overwritten by the unconditional completion update. The update takes the lock but does not validate the state it replaces.

**Observed fixture:** the final validator recorded `status=cancelling` and `cancel_requested=true`, then returned a valid result. The worker finished with `status=completed` while the cancellation flag remained true. Applying the stopped-run cleanup path removed the source directory. This deterministically demonstrates the state-transition gap and its cleanup consequence; it is not a timed reproduction against a live user service.

**Required fix:** under the run lock, recheck cancellation and the expected attempt/lifecycle state before publishing completion. Accepted cancellation must win over completion and preserve working files. Add a controlled final-validation/cancellation interleaving regression and a stopped-service retention assertion.

Status: **fixed and regression-tested**, including real VM post-stop retention.

### C-05 — P2: reply-validation failures still discard delegate diagnostics

Rules: groups 5 and 11 require retained failed-delegate output and actionable failure diagnostics.

Source: [invalid reply](worker/audit_worker.py#L666) and [invalid verification](worker/audit_worker.py#L673).

The recent logging correction records a tail only for process/transport failures. A zero-exit session whose reply cannot be read/parsed, or whose verifier output fails receipt/hash validation, returns through other failure branches without retaining its process output. The assignment is failed, but the diagnostic tail disappears.

**Observed fixture:** a fixed verifier exited zero with a diagnostic in process output and an invalid JSON reply. Its assignment became `invalid_agent_reply`; `events.jsonl` was not created. The analogous invalid-verification branch has the same omission by source inspection.

**Required fix:** centralize failed-session recording so process, transport, reply and verifier-validation failures all preserve the already-bounded tail with agent identity. Exercise both reply-validation branches and verify exported events. Keep quoted source distinct from trusted startup diagnostics.

Status: **fixed and regression-tested**, including downloadable event diagnostics for all reply-validation branches.

### C-06 — P2: one authentication failure can hide a recorded policy block on resume

Rules: groups 5 and 10 require explicit resolved-access acknowledgement before resuming any recorded provider policy block.

Source: [first-match failure selection](worker/audit_worker.py#L523) and [resume acknowledgement gate](worker/audit_worker.py#L1615).

The delegated-failure lookup returns the first current-attempt hardware-authentication or policy error. If it returns an authentication error, a later policy-blocked assignment is not considered. When the job's top-level reason is also authentication, resume does not require the policy acknowledgement despite that recorded policy block.

**Observed fixture:** two previously published agents were seeded with hardware-authentication and policy-block failures. With deterministic enumeration placing authentication first, a sealed checkpoint resumed to attempt 1 without `policy_access_resolved=true`. This represents concurrent failures with both assignments already present; no provider request was sent.

**Required fix:** scan all current-attempt assignments for policy blocks independently of which failure is displayed. Require acknowledgement if any such block exists. Test both enumeration orders, authentication-only failures and acknowledged recovery. This defect concerns auditctl's acknowledgement contract; it does not itself grant provider access or bypass provider enforcement.

Status: **fixed and regression-tested**, including both concurrent-failure enumeration orders and explicit acknowledged recovery.

### Initial rule-group coverage before remediation

| Group | Current result and qualification |
| --- | --- |
| 1. Ownership | Source reviewed; CLI, transport, snapshot and worker responsibilities remain separated. |
| 2. Repository/configuration | Checks passed: ES modules, no added dependencies, host defaults/overrides, credential-field rejection and planned-only private runtime. |
| 3. Credentials/connections | Source/fixture checks passed: protected SSH/sudo transport and bounded authentication probe. Hardware-key eligibility and native Keychain error paths remain externally dependent. |
| 4. Selection/upload | Checks passed: ignore semantics, recursive basename exclusions, tracked files, excluded submodules, no-follow reads, immutable bytes and upload digests/bounds. |
| 5. Model/skill/tools | Tool restrictions and startup gate checked; C-05/C-06 open. A fixed probe is not proof of later Daybreak authorization. |
| 6. Coordination/evidence | Existing fixtures passed: slots, minute conversion, per-agent deadlines, verified candidate reconciliation, character-range/check progress and actual authentication-result waiting. |
| 7. Sandbox/resources | VM fixtures passed: read-only mounts, no target network/credentials, scratch bounds, namespace process limits and aggregate cgroups. Removed caps remain removed by policy. |
| 8. Lifecycle/concurrency | Startup rollback, normal cancellation and stale recovery fixtures passed; C-04 exposes an untested finalization interleaving. |
| 9. Reports/completion | Schemas, receipts, hashes, candidate semantics and large report fixtures passed; C-04 permits completion after an accepted cancellation. |
| 10. Checkpoint/cleanup | Integrity, archives, explicit resume and normal retention fixtures passed; C-04/C-06 open. |
| 11. Runtime/testing | Installed readiness and existing suites passed; additional observations demonstrate missing race/failure coverage rather than a clean compliance result. |
| 12. Documentation | Local links, fences, command-free flow document and current minute/exclusion/authentication contracts checked. Model availability guidance was not re-certified through live provider requests. |

### Executed checks and limits

- Baseline isolated suite: **38 Node test groups passed**, including Python discovery, zero failures.
- Additional observations: all three temporary cases passed after correcting the concurrent-failure fixture setup. They assert the observed defects, not the desired fixed behavior; an initial fixture-setup error was not a production regression failure.
- Real VM integration passed: fixed authentication-gate responses and three-pass continuation; four overlapping agents; default 4 GiB and custom 2 GiB memory; zero swap, 256 tasks and one-CPU quota; namespace process control under controller load; cancellation, failed-service recovery, incomplete fetch, retention, checkpoint resume and normal cleanup. No live model request was made.
- Offline VM readiness passed sandbox/runtime/native-tool/MCP checks. Login status is not proof of hardware-key session eligibility or later provider acceptance.
- Python parsing, documentation links/fences, absence of CLI examples in the flow document, code inventory and tracked-sensitive-path checks passed. Large-data and removed-cap regressions remain in the passing suite.
- Privileged provisioning was not executed, real token values were not inspected, and the cause of the earlier four-delegate startup failure remains unknown because that older worker discarded its diagnostics. These new findings do not establish that the authentication probe caused that failure.

The verified remediation above closes C-04/C-05/C-06; earlier observations and rule-group rows describe the pre-fix baseline. Reassess after relevant future changes. All sections below describe earlier revisions and corrections.

---

## Follow-up: verified finding-bearing ledger units

The saved run `run-f72dd412bef04ef89fbfe1ef6b196b77` exposed another contract defect missed by the earlier scan: the pinned skill requires finding-bearing units to remain `candidate`, while auditctl treated every candidate as unfinished. The coordinator reported this conflict and removed finding links while relabeling units blocked. Final validation only displayed the incomplete metadata marker, hiding the resulting consistency errors.

**Fixed:** continuation and final validation now share independent record-verification checks. Candidate units with linked, verified final records retain their status and leave the pending queue; missing records or approvals and changed final hashes still prevent completion. A final `needs_validation` verdict can accurately preserve its external blocker. Consistency diagnostics now run after successful schema validation even when run metadata declares incomplete.

Three new regression cases cover standard-profile completion with retained candidate links, missing/changed records and required verification, quick-profile exact-hash approval, and consistency diagnostics under incomplete metadata. The standard case exercises the worker completion path without an extra pass. All 36 Node test groups (including the expanded Python suite), real VM integration fixtures and static checks passed. No model calls were made. Rules and user documentation were updated. This is fixed behavior in new workers; the saved run and its original pinned worker were not modified or resumed. Earlier inventory hashes below describe their respective reviewed revisions, not this subsequent change.

## Remediation verified

Both defects below are **fixed and regression-tested**. The worker now classifies delegated MCP closure before accepting a successful-process reply and treats it as an attempt-wide blocking failure. Explicit resume starts a fresh attempt after recovery.

Continuation now fingerprints normalized character-range read receipts and distinct check results alongside existing work/assignment evidence. Additional pages within one long line count as progress; duplicate reads/checks, timestamps and prose-only rewrites do not. Read ranges remain covered by checkpoint integrity checks and retained evidence.

Five new regression cases cover failed transport, quoted text in valid replies, prevention of coordinator continuation, evidence-only progress followed by duplicate-evidence stalling, and unique evidence with checkpoint/resume preservation. The large-source test also checks partial-line progress and overlapping rereads.

Verification: all **36 Node test groups passed**, including the expanded Python suite. Real VM integration fixtures passed continuation, concurrency, resource enforcement, cancellation, recovery, checkpoint resume and cleanup. Python parsing, documentation checks and whitespace checks passed. No model requests were made.

Revised 33-file code inventory SHA-256: `9526956c2899396bd7291110bf5e17f8ecba9d50fbeaa3c44ce63cb13f73432d`, using the algorithm below. The reviewed commit/hash below identify the pre-fix baseline; this remediation includes uncommitted worker and test changes. Existing runs/resumes retain their original workers; new runs receive these fixes.

## Reviewed baseline — two defects subsequently fixed

Review date: November 25, 2026. This section supersedes the historical scan below. Baseline: all twelve groups in [structure.md](structure.md), including worker-enforced continuation and the user-requested removal of independent source-file, sandbox descriptor/file, report and download caps.

**Pre-fix result: two confirmed compliance defects.** Existing regressions, VM integration fixtures and readiness checks passed. Two additional fixed probes reproduced gaps those tests did not cover. The subsequent fixes and verification are recorded above.

This is a workspace maintenance-compliance review using the security skill's relevant source and execution-safety guidance, not a full six-phase vulnerability audit or external certification. Priorities below are maintenance priorities, not vulnerability severity ratings.

### Revision and inventory

- Reviewed commit: `a19cd36f29b1f1ac202664324218fe0353e9dc8d`; worktree clean at the start.
- Reviewed all **33 code files**: 12 in `src/`, 4 in `helpers/`, 1 in `worker/`, 2 in `scripts/`, and 14 in `test/`. Also checked package metadata, runtime pins, dummy host configuration, ignore policy and documentation contracts.
- Inventory SHA-256: `56840129cd58a42b140d15b52110f0ca242c64ddeaddb0adaf59373c84aa0c2a`. Algorithm: sorted relative `.js`, `.py`, `.swift` paths in those directories; hash path, NUL, file bytes, NUL for each. Generated caches and temporary probes excluded.
- Credentials, real host configuration, private keys and retained audit results were excluded. A temporary two-case probe was run inside the test sandbox and removed afterward. Permanent regressions were added during the subsequent fix.

### C-01 — P2: delegated transport closure can be counted as completed work

Source: [run_delegate](worker/audit_worker.py#L619), [blocking_agent_failure](worker/audit_worker.py#L847), and the contrasting [coordinator transport check](worker/audit_worker.py#L1352). Rules affected: groups 5, 6 and 8.

The coordinator checks successful-session events for auditctl MCP transport closure. Delegates check only process exit status and the process controller's blocker before accepting their reply. A model session can return zero after a failed MCP call. Non-verifier delegates can then become completed assignments without a successful source read. Also, `mcp_transport_closed` is absent from the blocking-agent reason-code set.

**Sandbox observation:** a fixed hunter returned exit zero, an auditctl `read_source` MCP event with `error.message="Transport closed"`, and a final reply explaining that inspection failed. The existing `transport_failure` recognized the event as `mcp_transport_closed`; `run_delegate` nevertheless saved a completed assignment, and `blocking_agent_failure` returned no blocker. No provider request or live target was involved.

**Consequence:** the coordinator can continue after a transport failure contrary to the rule, spend further capacity and count unsuccessful inspection as completed work. This does not establish that a false final finding passes the other validators.

**Required fix:** classify delegated transport errors before accepting replies, persist the failed assignment and original cause, and include that reason code in the blocking guard. Add tests for zero-exit transport failure, blocking subsequent work, and explicit recovery on resume. Preserve valid replies and ordinary quoted source text.

Status: **fixed**; delegated transport errors now fail the assignment and block further work until explicit resume. Verified by permanent regressions.

### C-02 — P2: stall detection omits new source-read and check evidence

Source: [coverage_progress](worker/audit_worker.py#L841) and [the stall decision](worker/audit_worker.py#L1370). Rules affected: groups 6 and 11.

The progress fingerprint contains pending-work fields and completed/failed assignment fields only. It omits source-read receipts and sandbox-check evidence. A corrective pass that records new evidence without yet changing the queue or assignments can therefore be classified as `coverage_stalled`, even though the rule permits this stop only when no recorded work/evidence progress occurred. Ignoring prose-only report rewrites remains intentional.

**Sandbox observation:** computed the fingerprint for a deferred source-backed unit, performed its first real `read_source`, and recorded a fixed successful `sandbox_exec` result. Confirmed creation of `reads-coordinator.json` and `checks.jsonl`; the fingerprint remained exactly equal. That equality is the worker's stall condition. This proves the fingerprint omission, not a live model early-stop incident.

**Required fix:** include meaningful newly covered read ranges and distinct check-evidence identities. Deduplicate repeated reads/checks and exclude timestamps and prose-only changes so no-op activity cannot defeat the guard. Test new-evidence continuation and duplicate-evidence stalling under the same deadline and assignment cap.

Status: **fixed**; character-range receipts and distinct check evidence now affect progress, while duplicates do not. Verified through continuation and checkpoint/resume regressions.

### Pre-fix rule-group coverage

| Group | Current result |
| --- | --- |
| 1. Component ownership | Source reviewed; no additional defect found. |
| 2. Repository/configuration | Source and applicable configuration/CLI fixtures passed. |
| 3. Credentials/connections | Source and dummy fixtures passed; full native Keychain behavior excluded. |
| 4. Workspace selection/upload | Ignore, filter/hook, safe-read, integrity, duplicate and size-policy fixtures passed. |
| 5. Model/skill/tools | Restricted inventory and pins passed; **C-01 open**. |
| 6. Agents/evidence | Slots, publication, record hashes, receipts and progressing continuation passed; **C-01/C-02 open**. |
| 7. Sandbox/resources | Kernel and sandbox fixtures passed; user-removed caps remain removed. |
| 8. Lifecycle/concurrency | Startup, cancellation, stale recovery and fetch/resume fixtures passed; **C-01 open**. |
| 9. Reports/completion | Source/schema/evidence and large-report fixtures passed; semantic review remains model-dependent. |
| 10. Checkpoint/cleanup | Integrity, archives, retryability, retention, successful cleanup and pruning fixtures passed. |
| 11. Runtime/testing | Pins and existing tests passed; two missing regression cases identified above. |
| 12. Documentation | Local links/fences and no-command flow checks passed; transport/no-progress claims are qualified by C-01/C-02. Model availability guidance was not independently revalidated with the provider. |

### Initial scan verification

- Baseline sandbox suite: **36 Node test groups passed**, including Python discovery, zero failures. The suite also passed with both temporary observation probes included; those probes asserted the observed defects, not desired fixed behavior.
- VM integration: three-pass continuation, four overlapping agents, custom memory, running/queued cancellation, failed-service recovery, incomplete fetch, failure retention, resume, successful cleanup, namespace startup under 70 controller threads, process bounds, and removed descriptor/file caps all passed.
- Kernel limits: default memory `4294967296`, swap `0`, tasks `256`, CPU `100000 100000`; custom memory `2147483648` passed.
- Large-data regressions: 5 MiB source, 9 MiB report lifecycle, decoded download above 56 MiB, and explicit capture above 80 MiB passed.
- VM readiness: sandbox passed; Codex installed/login configured; native tools restricted; all ten expected MCP tools and validators available.
- Installed pins verified: Node `24.22.3`, Codex `0.172.0`, Cloudflare commit `c1c8a8c1471069fb0e188eeaff69b8e8db6564a8`, skill SHA-256 `8513eb3b2c39b8d05ef4f47b32ef4d18280b93a5efb91d8df6272f7435034af5`.
- Static checks: Python AST parsing, inventory, documentation links/fences, absence of CLI commands in `audit-flow.md`, no tracked sensitive paths and whitespace checks passed.

All repository test execution used the isolated VM sandbox with no target network access or mounted host credentials and explicit resource/time controls. Integration used fixed trusted fixtures. **No model requests were made.** No root provisioning, runtime upgrades, credential rotation or deletion of retained user runs occurred.

Login status does not prove live Daybreak/model eligibility. Native macOS Security-framework error paths and root provisioning remain source-reviewed exclusions. Buffered artifact transport still depends on memory/disk. Model evidence consistency does not establish exhaustive review, and existing pinned workers were not migrated. Reassess after fixing C-01/C-02.

---

## Historical scan and continuation follow-up

Review date: November 25, 2026. Baseline: [structure.md](structure.md), including the user-directed removal of independent source-file, sandbox descriptor/per-file write, shared-report, and download-size caps.

**Follow-up correction:** the original scan missed a workflow-enforcement gap exposed by a later audit: a standard coordinator deferred critic-discovered source work and stopped despite having time and agent capacity. The original no-new-violation conclusion below did not establish that behavior. Worker-enforced continuation and explicit regression coverage have now been added; see the follow-up section.

The original executed checks passed, but that result was not sufficient to establish complete workflow compliance. Some requirements remain source-reviewed or externally dependent; this is not an external regulatory certification, a guarantee of exhaustive vulnerability coverage, or proof of live Daybreak authorization.

## Follow-up: critic-discovered work must continue

- `structure.md` now explicitly requires worker-enforced continuation for standard/deep audits, rather than accepting a correct incomplete marker as justification for abandoning available work.
- The worker derives a source-backed queue from planned, in-progress, candidate and deferred ledger units. It rejects completion while addressable work remains and starts a fresh coordinator pass with saved reports, replies and evidence.
- All coordinator passes share one attempt deadline and assignment capacity. The worker reserves further review/verification capacity, retains pass events and reports continuation progress. There is no two-wave limit.
- Quick does not gain extra hunter waves. Genuine external blockers, provider/authentication/transport/resource failures, cancellation, exhausted budgets and a corrective pass without recorded progress stop explicitly and retain their checkpoint.
- Seven added regression cases cover three progressing passes with evidence reuse, false completion/no-progress, profile and external-blocker handling, provider stops, shared deadlines, insufficient reserves and quick's single-wave behavior.
- A real VM service completed a three-pass fixed-response continuation fixture. No model requests were made; this is orchestration verification, not a successful live model audit.
- The sandbox regression suite still passes all 36 Node test groups, including the expanded Python suite. Existing runs retain their old worker, so this correction applies to new workers rather than silently migrating old checkpoints.

## Original reviewed revision and scope

- Reviewed code commit: `e03b1faf90515b47afcb5ef33b29863473471156`.
- During the original scan the workspace was clean and remained at that revision through verification. The later continuation correction changes application code and is covered separately above; the inventory hash below identifies the original scan, not the revised worker.
- Reviewed implementation/test inventory: **33 files** under the five code directories below, plus `package.json`, `runtime-lock.json`, `.gitignore`, host examples, and repository documentation.
- Code inventory SHA-256: `61d76604671edc328c51644b9d900e339b90b2521166b40fdae180f49b1c0436`. Computed over sorted relative code paths, with each path and its file bytes separated by NUL bytes.
- Private credentials, real host configuration, installed tools outside this repository, and retained user audit results were not treated as application source or copied into the regression sandbox.

| Directory | Files | Scope |
| --- | ---: | --- |
| `src/` | 12 | CLI, option validation, configuration, credentials, SSH, subprocess handling, pipeline, runtime lock, bootstrap, provisioning. |
| `helpers/` | 4 | Snapshot selection, safe local result writes, ASKPASS, macOS Keychain adapter. |
| `worker/` | 1 | VM transport, lifecycle, model runtime, MCP, agents, sandbox, evidence, reports, checkpoints, retention and cleanup. |
| `scripts/` | 2 | Isolated regression runner and fixed VM integration harness. |
| `test/` | 14 | JS/Python regressions and model-free VM fixtures. |

## Complete rule-group coverage

“Checked” means source inspection supported by the applicable executed tests. It does not mean every prose requirement has a complete machine-verifiable proof.

| Baseline group | Result | Evidence and qualifications |
| --- | --- | --- |
| 1. Component ownership | Checked | CLI dispatch, configuration/credentials, snapshot selection, result writes, and worker policy remain in their documented layers. No new public service or duplicated model runtime was introduced. |
| 2. Repository/configuration | Checked | ES modules, package executable, standard-library implementation, current-directory host defaults, explicit path expansion, rejected obsolete credential fields, option validation, and planned-only private LLM labeling. |
| 3. Credentials/connections | Source and fixture checks passed | Single-use password delivery, isolated SSH agents, host-key checks, forwarding restrictions, protected sudo input, cleanup and UTF-8 integrity have regression coverage. Actual macOS Security-framework access and a new live sign-in were not performed. |
| 4. Selection/upload | Checked | Root/nested/inherited Git ignore behavior, tracked ignored files, hook/filter suppression, host-file exclusion, no-follow file reads, stable hashes, aggregate digest verification, duplicate rejection, workspace/file-count bounds and large source-file acceptance. |
| 5. Model/skill/tools | Checked with external access excluded | Explicit model and Daybreak settings, disabled native tools, runtime inventory checks, stdin/stdout MCP, coordinator-only writes/delegation/checkpoints, and provider-error classification. VM readiness passed; live provider authorization remains unverified. |
| 6. Agents/evidence | Checked | Atomic assignment publication, real process-held slots, four simultaneous fixture agents, independent role checks, immutable record hashes, actual source-read receipts, and coverage/verification regressions. Model review quality is not established by counts alone. |
| 7. Sandbox/resources | Checked | Read-only source/toolchain, disposable scratch, no host home/credentials/network, whole-job limits, process limits inside the user namespace, bounded captured stdout, and process deadlines. Fixed VM probes demonstrated removed descriptor/per-file write caps without removing process limits. |
| 8. Lifecycle/concurrency | Checked | Startup rollback, cancellation, orphan recovery, stale-observation protection, process completion after stdout closure, and download/resume serialization. |
| 9. Reports/completion | Checked | Seven allowed shared artifacts, atomic writes, final source/schema/ledger/evidence checks, genuine verifier receipts, preserved incomplete reasons, and paginated report reads. A 9 MiB report survived the full saved-artifact lifecycle. |
| 10. Checkpoints/cleanup | Checked | Evidence-before-seal ordering, retryable finalization, stopped-service checks, snapshot/worker/runtime/configuration binding, attempt archives, prior-work reuse, failure retention, successful cleanup and safe worker pruning. |
| 11. Versions/testing | Checked; privileged installation excluded | Runtime pins, installed skill digest, readiness checks, isolated regressions and model-free integration fixtures passed. Provisioning was syntax/source checked, not applied to the VM. |
| 12. Documentation | Checked | Current resource policy, passive skill/active-process distinction, component ownership, roadmap labeling, valid local links, balanced code fences, and absence of CLI command examples in `audit-flow.md`. |

## Executed verification

| Check | Observed result |
| --- | --- |
| Isolated regression suite | **36 Node test groups passed**, including the Python regression suite; zero failures. |
| Large source file | A 5 MiB file passed snapshot, upload, integrity verification and paged reads; a smaller total workspace budget still rejected it. |
| Large report lifecycle | A 9 MiB report passed MCP submission, paged reading, incomplete-state preservation, checkpoint sealing, fetch and resume archiving. |
| Download sizes | Files above 8 MiB and a decoded bundle above 56 MiB saved successfully with hash/path/overwrite protections. |
| Fetch capture ceiling | Source inspection confirmed unlimited capture is selected only for fetch; an 81 MiB subprocess-capture regression passed. This was not an 81 MiB live model response. |
| VM concurrency | Four independent delegated fixture processes overlapped in execution. |
| VM memory configuration | Default kernel memory cap was `4294967296` bytes; a custom `2147483648`-byte cap also passed. |
| VM aggregate controls | Zero swap, 256 tasks, and CPU quota `100000 100000` were reported by the kernel. |
| Sandbox under controller load | Namespace startup succeeded with 70 idle controller threads; the previous process-limit placement reproduced its expected failure. |
| Removed sandbox caps | A fixed check opened 90 descriptors and created a 9 MiB file. The 64-process namespace limit remained enforced. |
| Cancellation/recovery | Running and queued cancellation, failed-service recovery, terminal result fetch, failure retention, normal-exit cleanup and explicit checkpoint resume passed. |
| VM readiness | Production sandbox controls, installed Codex authentication status, pinned versions/digest, restricted native tools and the expected ten MCP tools passed. |
| Static/repository checks | Python parsing, package contract, removed-cap checks, tracked-sensitive-path check, documentation links/fences, no-command flow document and `git diff --check` passed. |

Regression execution had no external network or mounted host credentials, used disposable source/scratch directories, and ran with explicit memory, CPU, process, storage and time limits. VM integration checks used fixed dummy fixtures. **No model requests were made.** No credentials were rotated, no runtimes were upgraded, and no retained user run was deleted.

## Current size-policy compliance

- No independent source-file size cap; the total workspace budget remains 64 MiB by default, configurable up to 128 MiB, with at most 10,000 files.
- No auditctl-imposed sandbox descriptor or individual-file write cap. Inherited OS limits and the 64 MiB scratch capacity remain applicable.
- No auditctl byte cap on shared reports, evidence files, checkpoint artifacts, result files or result bundles. Artifact reads, MCP report submission, checkpoint/archive copying and SSH fetch capture do not reintroduce the removed caps.
- Source/report pagination, per-check captured-output bounds, ordinary command-output bounds, model/context limits and application transport controls for other operations remain separate controls.
- The pinned Cloudflare validators remain unchanged: each structured JSON input has its upstream 5 MiB limit and associated schema, collection and nesting constraints. These are not auditctl Markdown-report or download caps.

## Remaining validation limits

1. **Live Daybreak access:** no provider request was used to test account eligibility, hardware-key session authentication, model availability, or provider-side concurrency behavior. Login-status/readiness success is not proof of these. The reported three-versus-four-agent correlation has not been established as a cause of the hardware-key error.
2. **Native and privileged operations:** the Swift Keychain adapter was source-reviewed; Linux tests do not exercise the real macOS Keychain. Root provisioning was not executed. These are verification exclusions, not newly observed failures.
3. **Target secrets:** known operational credential paths are excluded and were not tracked. Filename/path exclusions cannot certify that arbitrary target source has no embedded secrets; real audits may send selected source to the configured provider.
4. **Model semantics:** source-read receipts, assignment history and validator checks support evidence consistency, not exhaustive review or the truth of every finding. Procedural skill requirements and model-generated prose still require judgment.
5. **Large artifacts:** report/download transport is currently buffered JSON/base64; available memory and disk still constrain practical artifact sizes. Removing byte caps does not create infinite capacity.
6. **Existing runs:** pinned workers and existing checkpoints were not migrated. Updated local code and tests do not change the behavior of an older run automatically.

Reassess this report after relevant code, runtime-pin, policy or provider changes.
