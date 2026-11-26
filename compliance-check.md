# Workspace compliance check

Review date: November 25, 2026. Baseline: [structure.md](structure.md).

Subsequent user-directed policy changes removed the independent source-file cap, sandbox descriptor/per-file write caps, shared report cap, and result file/bundle caps. The historical 56 MiB correction below is superseded. Current execution retains workspace, scratch, memory, CPU, process, time, and upstream validator constraints; see structure.md for the current rules.

This is a source and behavioral review of this project's maintenance rules, not certification against an external security or regulatory standard. Scope includes all 33 JavaScript, Python, and Swift implementation/test files under `src/`, `helpers/`, `worker/`, `scripts/`, and `test/`, plus package metadata, runtime pins, host examples, ignore rules, and repository documentation. Private host configuration, credentials, and retained user audit results were not scanned as application source.

## Coverage by rule group

| Rule group | Review result and evidence |
| --- | --- |
| Component ownership | Reviewed the CLI, local pipeline, credentials/SSH, helpers, VM worker, and test harnesses against their documented responsibilities. Runtime policy remains worker-owned. |
| Repository/configuration | Corrected acceptance of obsolete credential references and inconsistent run-option validation. Confirmed the package executable and standard-library architecture; private LLM support remains planned. |
| Credentials/connections | Reviewed Keychain stdin transport, password socket delivery, SSH host trust, isolated SSH agents, and sudo input. Corrected split UTF-8 handling for password input and subprocess text. Real Keychain operations were not performed. |
| Selection/upload | Reviewed Git ignore selection, hook/filter suppression, exclusions, no-follow reads, upload bounds, and hashes. Corrected quoted home-path host-file exclusion and added aggregate snapshot-digest verification on the VM. |
| Model/skill/tools | Reviewed explicit model/Daybreak propagation, native-tool restrictions, coordinator-only operations, and provider failure handling. VM readiness checks passed. Live provider authorization was not tested. |
| Agents/evidence | Reviewed assignment publication, process-held concurrency slots, role boundaries, record hashes, source-read receipts, and independent-verifier requirements. Regression cases passed. |
| Sandbox/resources | Reviewed environment and mount restrictions, namespace/process-limit placement, output bounds, scratch disposal, and cgroup checks. VM production sandbox health and resource probes passed; regression execution was independently sandboxed. |
| Lifecycle/concurrency | Reviewed startup rollback, cancellation, orphan recovery, stale-state protection, and download/resume serialization. Regression cases passed. |
| Reports/completion | Reviewed canonical filenames, atomic writes, source/ledger consistency, installed validator invocation, and incomplete-state handling. Tests passed; model-authored findings were not independently audited as part of this check. |
| Checkpoints/cleanup | Reviewed sealing order, immutable configuration, source/evidence verification, attempt archives, retry behavior, failure retention, and successful cleanup. Regression cases passed. |
| Versions/testing | Corrected bootstrap's permissive Node check to require the pinned version. Installed Codex, Node.js, skill revision/digest, and MCP readiness passed the VM check. No runtime upgrade or privileged provisioning was performed. |
| Documentation | Checked current defaults, component boundaries, planned-feature labeling, and links. Detailed execution documentation remains free of CLI command examples. |

## Corrections made

| Issue | Correction |
| --- | --- |
| Dry runs accepted invalid profile/timeout settings that execution rejected. | A shared run-option validator now runs before both preview-only dry runs and actual execution. |
| An explicitly empty model could silently select Codex's default. | Local and VM validation reject empty, malformed, or whitespace-bearing explicit model IDs. |
| Obsolete top-level `credentialRef` was silently ignored. | Host validation rejects it with migration guidance. |
| Configuration loading expanded `~/`, while snapshot exclusions did not. | Both use the same host-path resolver; a regression checks actual preview exclusion. |
| Bootstrap accepted a sufficiently recent but unpinned Node installation. | Bootstrap now requires the exact version recorded in `runtime-lock.json`. |
| Upload/source checks verified individual files without recomputing the manifest's aggregate snapshot digest. | The VM recomputes the digest during upload and subsequent source verification. |
| The local result writer depended on its JS caller for the total download bound. | The Python writer now independently enforces the cumulative 56 MiB limit before creating output. |
| Splitting a UTF-8 character across reads could corrupt password input or subprocess output. | Streaming decoders preserve characters across terminal, stdout, and stderr chunks. |

## Verification performed

- All **34 Node test groups passed** inside the isolated VM regression sandbox, including the Python regression suite.
- Regression execution had no external network, no mounted host credentials, a disposable source copy, bounded scratch storage, and explicit CPU, memory, process, file-size, and wall-clock limits.
- The VM readiness check passed production sandbox controls, pinned runtime/skill integrity, restricted native tools, and the ten-tool MCP bridge.
- The VM resource probe reported 4 GiB memory, zero swap, 256 tasks, and one CPU quota.
- The tracked-file check found no real `hosts.json`, `.auditctl/` contents, `audit-results/` contents, or private `.pem`/`.key` files in version control.
- Formatting checks passed. No model requests were made, no credentials were rotated, and no retained user audit results were deleted.

## Limits of this check

- Daybreak account eligibility, hardware-key authentication, model permissions, and live provider responses remain external requirements. A successful login-status or readiness check does not establish them. The reported correlation between three versus four agents has not been established as a cause of the hardware-key rejection.
- The Swift Security-framework adapter was inspected as source; Linux tests do not exercise actual macOS Keychain access. Root provisioning scripts were reviewed and syntax-checked by the tests, not applied to the VM during this review.
- Credential exclusion is based on known paths and filenames. It cannot certify that arbitrary target source contains no embedded project secrets; selected source may be sent to the configured model provider during a real audit.
- Worker checks establish recorded workflow and evidence consistency, not the correctness of every model claim or exhaustive coverage. Some skill requirements depend on model review and cannot be proven by a test count or completion marker alone.
- Existing runs and checkpoint resumes retain their original worker. New worker fixes apply to new runs; no stored checkpoint was silently migrated.

No additional confirmed violation of the reviewed baseline remains from these cases. This does not establish that the project is free of bugs, and this dated result must be reassessed after relevant changes.
