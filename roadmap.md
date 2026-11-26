# Roadmap

## Private LLM runtime shared with vsc_genai

Status: planned. Audit execution currently uses Codex; private LLM support is not implemented.

Integrate auditctl with the dedicated standalone chat in the sibling `../vsc_genai` project. Reuse its private LLM gateway client and agent-loop behavior so audits can use the private gateway as an alternative to Codex. This targets the dedicated chat path, not VS Code's native Chat interface.

The dedicated chat has its own interface, but its current agent loop still uses VS Code APIs internally. Extract a headless core that both projects can use without requiring VS Code on the audit VM.

### Intended structure

```mermaid
flowchart LR
    Chat[vsc_genai dedicated chat] --> Core[Shared headless agent core]
    Runner[auditctl VM runtime adapter] --> Core
    Core --> Gateway[Private LLM gateway]
    Chat --> ChatTools[Existing chat workspace tools]
    Runner --> MCP[auditctl MCP tools]
    MCP --> Source[Uploaded source]
    MCP --> Sandbox[Sandboxed checks]
    MCP --> Reports[Reports and evidence]
```

The shared core handles model requests and the model/tool loop. Each host supplies its tool adapter, configuration, credentials, progress callbacks, and cancellation. The audit adapter exposes only auditctl's restricted tools. The dedicated chat retains its existing workspace tools and approval behavior.

### Implementation steps

1. **Define a runtime interface in auditctl.** Separate coordinator and delegated-agent execution from Codex-specific commands, authentication checks, event parsing, and structured verifier output. Keep Codex as a supported runtime.
2. **Extract the shared headless core.** Start with `vsc_genai/src/openaiClient.ts` and the reusable behavior in `agentLoopService.ts`. Separate VS Code model selection, tool invocation, settings, SecretStorage, logging, and cancellation wrappers from the core. Package and version the shared code explicitly rather than relying on sibling-directory imports at runtime.
3. **Support the gateway's tool protocol.** Reuse native function-call handling and, where needed, the dedicated chat's prompt-compatible tool-call parsing. Validate requested tool names and arguments before execution. Bound model/tool iterations, input context, response sizes, and request timeouts; preserve structured gateway failures.
4. **Add VM configuration and credential provisioning.** Configure runtime, gateway URL, model, tool-calling mode, context limits, and request timeout. Verify gateway connectivity from the VM. Define credential provisioning consistent with local Keychain usage and unattended VM execution; do not assume VS Code SecretStorage is available on the VM. Keep gateway credentials out of uploaded source, logs, reports, and target sandboxes.
5. **Connect the runtime to auditctl's tools.** Implement an MCP client adapter for the existing VM worker bridge. Use the Cloudflare instructions and report contract through `read_skill`. The skill remains passive files; the worker reads those files and executes the supplied validator scripts.
6. **Support coordinator and independent agents.** Run separate private LLM sessions for reconnaissance, hunting, criticism, and verification. Preserve configurable concurrency, whole-job resource limits, timeouts, cancellation, progress reporting, and post-run cleanup. Keep dependent verification stages ordered.
7. **Preserve evidence and report requirements.** Bind verifier responses to the exact finding record and actual source reads. Enforce the same schemas, source integrity checks, assignment receipts, and report consistency requirements for both runtimes. Record the runtime, model, and non-secret configuration with each run.
8. **Validate both integrations.** Use a fake gateway to test streamed responses, tool-call formats, malformed calls, context limits, errors, cancellation, concurrency, and structured verification. Check that the dedicated chat retains its existing behavior. Then perform an authorized VM integration test against the private gateway and verify report download and cleanup.

### Completion criteria

- The private runtime runs on the VM without VS Code or Codex installed for that runtime.
- Both the dedicated chat and auditctl consume the shared headless core through their own adapters.
- A user can select Codex or the private LLM runtime explicitly; there is no silent fallback to another provider.
- Private-runtime audits use only the audit tool allowlist and retain the same sandbox and evidence requirements.
- Model responses alone cannot mark a run complete; worker validation remains mandatory.
- Gateway failures, tool-protocol incompatibility, and resource or iteration limits produce explicit incomplete runs.
- A complete private-runtime audit can be downloaded, reviewed, and cleaned up using the existing run lifecycle.

This roadmap does not require a chat UI on the VM or reuse the chat's general editing and command tools for audits. A particular private model's ability to complete the audit workflow must be demonstrated through testing.
