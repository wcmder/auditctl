# Complete workspace compliance check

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
