# Complete workspace compliance check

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
