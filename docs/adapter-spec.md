# agent-guardrails Host-Adapter Spec

**Status:** Implemented for Claude Code, OpenAI Codex CLI, Google Gemini CLI, GitHub Copilot CLI/VS Code/JetBrains Copilot, OpenCode, Hermes, and JetBrains Junie CLI (updated 2026-12-15). The shared policy engine, scanner, audit, hook adapters and installers are in Rust. Host/IDE combinations and API version drift still need real-runtime validation. See [architecture](architecture.md), [threat model](threat-model.md) and the [intelligence confidence note](intel-confidence.md).
**Original date:** 2026-06-22
**Goal:** Make agent-guardrails govern coding-agent tool execution across Claude Code, OpenAI Codex CLI, Google Gemini CLI, GitHub Copilot (CLI/VS Code/JetBrains), OpenCode, Hermes, and JetBrains Junie from one shared policy core, with thin per-host adapters. This is what makes the "governance for AI agents, any runtime" positioning concrete and credible for the OpenAI and Google partner networks.

---

## 1. Honest current state

agent-guardrails today is a **Claude Code hook pack**, not a framework. It contains:
- 5 bash interceptors (`scripts/{terraform,database,kubernetes,cloud,git}-guard.sh`), each extracting `.tool_input.command` via `jq` and grepping it against a hardcoded `BLOCKED_PATTERNS` bash array. Exit 0 = allow, exit 2 = block.
- `settings.json` with a `permissions.deny` array (Claude Code's `Bash(command:<glob>)` DSL).
- `hooks.json` wiring `PreToolUse` on the `Bash` matcher to each script.
- `policies/*.md` (human-readable docs, not parsed by code).

Key facts from the audit:
- **Zero model-vendor coupling.** No Python, no LLM SDK, no model API calls. The framework never talks to a model - it only inspects commands a host agent already decided to run.
- **The coupling is to Claude Code the host agent** (its hook protocol, config dir, permission DSL, `tool_input.command` JSON envelope).
- **The enforcement logic is already vendor-neutral** (regex blocklists over a command string). Only the "integration shell" is host-specific.
- **One intervention point only** (pre-Bash-exec). No input, tool-response, or output hooks. `PostToolUse` is not wired.
- **Policy is duplicated** across 5 bash files - no single source of truth.

So this spec generalizes an existing, working, narrow artifact - it does not retrofit an abstract framework. That's good: the core enforcement is proven; we are extending its reach, not redesigning it.

## 2. The converged opportunity (verified Jun 2026)

All three coding-agent CLIs now ship a pre-tool-execution hook with the same shape: the host pipes a JSON object (tool name + tool input) to a command on stdin, and the command can deny, allow, or rewrite the call before it runs.

| Host | Event name | Config location | stdin shape | Deny verdict | Bash tool name |
|---|---|---|---|---|---|
| **Claude Code** (current) | `PreToolUse` | `.claude/settings.json` + `.claude/hooks.json` | `{"tool_input":{"command":"..."}}` | exit code 2 (stderr = reason) | `Bash` |
| **OpenAI Codex CLI** | `PreToolUse` | `~/.codex/hooks.json` or `config.toml` `[hooks]` (project `.codex/`, plugin, or managed) | `{"tool_name","tool_input","tool_use_id","turn_id","session_id","cwd","permission_mode",...}` | JSON `{"permissionDecision":"deny"}` (any deny wins) | `Bash` (and `apply_patch`) |
| **Google Gemini CLI** | `BeforeTool` | `.gemini/settings.json` `hooks` object (user `~/.gemini/` or project `.gemini/`); separate TOML policy engine in `~/.gemini/policies/` | `{"tool_name","tool_input","mcp_context"}` | JSON `{"decision":"deny","reason":...}` or exit code 2 | `run_shell_command` |

Differences are small and live at the edges: event name (`PreToolUse` vs `BeforeTool`), config file/format (`hooks.json` vs `config.toml` vs `settings.json`), the exact stdin JSON envelope, the verdict mechanism (exit code vs JSON), and the Bash tool's name. The shared substance - "intercept a shell command before it runs, decide allow/deny" - is identical across all three.

Sources: [OpenAI Codex Hooks](https://developers.openai.com/codex/hooks), [Codex config-advanced](https://developers.openai.com/codex/config-advanced), [Codex PR #17563 (PermissionRequest hooks)](https://github.com/openai/codex/pull/17563), [Gemini CLI hooks reference](https://raw.githubusercontent.com/google-gemini/gemini-cli/main/docs/hooks/reference.md), [Gemini CLI settings](https://github.com/google-gemini/gemini-cli/blob/main/docs/cli/settings.md), [Google Developers Blog: Gemini CLI hooks (Jan 2026)](https://developers.googleblog.com/en/tailor-gemini-cli-to-your-workflow-with-hooks/).

## 3. Design goals

1. **One policy, many hosts.** A single neutral policy file is the source of truth; per-host adapters emit host-native config and handle host-native stdin/verdict shapes.
2. **Thin adapters.** Adapters do only envelope parsing + verdict translation + config emission. All allow/deny logic lives in a shared core.
3. **No model coupling, ever.** The core never imports an LLM SDK or calls a model. It is a command-string policy engine. (Already true; the spec preserves it.)
4. **Non-invasive to the current Claude Code path.** The existing bash scripts keep working; the spec factors out the shared policy they currently duplicate.
5. **Honest scope.** Ship the pre-exec tool-call interception across three hosts. Do NOT overclaim the four-point intervention model (input/tool-response/output) until those points are built - flag as future scope (Section 9).

## 4. The neutral policy schema (single source of truth)

Replace the 5 duplicated `BLOCKED_PATTERNS` bash arrays with one file. Proposed format: **YAML**, human-editable, one file per domain (or one combined file with domain sections).

```yaml
# policies/guardrails.yaml - the single source of truth
version: 1
domains:
  terraform:
    description: "Protect Terraform state and production infrastructure"
    rules:
      - id: no-destroy-without-target
        pattern: 'terraform destroy(?!.*-target)'
        severity: block
        reason: "terraform destroy without -target is blocked; scope your destruction"
      - id: no-state-rm
        pattern: 'terraform state rm'
        severity: block
        reason: "terraform state rm can corrupt state; use a planned removal"
  databases:
    rules:
      - id: no-drop-database
        pattern: 'DROP (DATABASE|SCHEMA)'
        severity: block
        reason: "DROP DATABASE/SCHEMA blocked"
  # ...kubernetes, cloud, git...
```

Field contract:
- `pattern` - regex applied to the canonical command string (case-insensitive, matching current `grep -qiE` behavior).
- `severity` - `block` (deny) today. `warn` / `log` are future scope (requires a non-blocking verdict path, which not all hosts support identically - see Section 9).
- `reason` - returned to the agent/user as the deny message.
- `id` - stable identifier for audit/config references.

The core loads this file and evaluates the command against all matching domain rules. First block wins (or all blocks collected - implementation decision; current bash scripts block on first match).

## 5. The host-adapter interface (4 seams)

Every host adapter implements four things. This is the contract.

### Seam 1 - Config emission
Translate the neutral policy into the host's native config + hook wiring, written to the host's config directory.
- Claude Code: emit `.claude/settings.json` (`permissions.deny` array) + `.claude/hooks.json` (`PreToolUse` on `Bash` matcher -> adapter command) + install scripts to `~/.claude/scripts/`.
- Codex: emit `~/.codex/hooks.json` or `config.toml` `[hooks]` (`PreToolUse`, regex matcher `Bash` -> adapter command). Respect the trust/hash-review flow (the emitted hook command must be reviewable via `/hooks`).
- Gemini: emit `.gemini/settings.json` `hooks.BeforeTool` (matcher `run_shell_command` -> adapter command). Note project-level hooks are fingerprinted.

### Seam 2 - Hook event + matcher
Wire the adapter to the host's pre-exec event with the correct event name and tool matcher.
- Claude Code: event `PreToolUse`, matcher `Bash`.
- Codex: event `PreToolUse`, matcher regex `Bash` (also consider `apply_patch` for file-mutation rules in future).
- Gemini: event `BeforeTool`, matcher regex `run_shell_command`.

### Seam 3 - stdin envelope -> canonical command
Parse the host's stdin JSON and extract a canonical `command: string` (plus optional `tool_name`, `cwd`) for the core to evaluate.
- Claude Code: `jq -r '.tool_input.command'`.
- Codex: parse `tool_input.command` from the richer envelope (also exposes `cwd`, `permission_mode` if needed).
- Gemini: parse `tool_input.command` (tool is `run_shell_command`).

### Seam 4 - verdict translation
Translate the core's allow/deny decision into the host's native verdict mechanism and exit cleanly.
- Claude Code: block = exit 2 with reason on stderr; allow = exit 0.
- Codex: block = emit JSON `{"permissionDecision":"deny","message":"<reason>"}` to stdout; allow = `{"permissionDecision":"allow"}` (or exit 0). Any deny wins when multiple hooks match.
- Gemini: block = emit JSON `{"decision":"deny","reason":"<reason>"}` to stdout, or exit 2 (stderr = reason); allow = exit 0 / `{"decision":"allow"}`.

## 6. The shared core

One guard engine that all three adapters call. Input: a canonical command string (+ optional context). Output: an allow/deny decision + reason. Behavior: load `guardrails.yaml`, evaluate the command against matching rules, return the verdict.

**Implementation language - decision point (not mandated by this spec):**
- **Option A (stay bash):** a single `core/guard.sh` that sources a generated `patterns.sh` (derived from `guardrails.yaml` at install time). Zero new runtime deps. Closest to today. Keep `jq` + `grep`. Adapters are thin bash wrappers handling seams 3-4 per host.
- **Option B (small Python core):** a `core/guard.py` that reads `guardrails.yaml` directly (PyYAML). More maintainable, testable, and extensible to non-block severities and structured audit logging. Adds a Python dependency at runtime. Adapters can stay bash (calling `python3 core/guard.py`) or be Python.

**Decision (December 2026): Option C — one Rust binary with an embedded JSON policy.**
The reasons are portability (Windows had no supported path under Bash/jq), testability,
fail-closed parsing, a small trusted computing base, and a single binary that can be the
host hook itself rather than a shell wrapper. Runtime dependencies are limited to
`serde_json` and `regex`. The adapter contract in Section 5 is still the contract; the
Claude adapter is implemented, the Codex/Gemini hook envelopes are implemented in the
`hook` command, and config emission is implemented for Codex and Gemini as well as the later
Copilot, OpenCode, Hermes and Junie hosts. Host-specific installers differ in config format
and trust review; see [architecture](architecture.md). Legacy bash scripts remain for old
installs.

## 7. Proposed repository structure

```
agent-guardrails/
  policies/
    guardrails.yaml          # single source of truth (Section 4)
  core/
    guard.sh (or guard.py)   # shared engine (Section 6)
  adapters/
    claude-code/
      emit-config.*          # seam 1: write .claude/settings.json + hooks.json
      hook.sh                # seams 3-4: parse tool_input.command, call core, exit 0/2
    codex/
      emit-config.*          # seam 1: write ~/.codex/hooks.json
      hook.*                 # seams 3-4: parse codex stdin, call core, emit permissionDecision JSON
    gemini/
      emit-config.*          # seam 1: write .gemini/settings.json hooks
      hook.*                 # seams 3-4: parse gemini stdin, call core, emit decision JSON / exit 2
  docs/
    adapter-spec.md          # this file
  tests/
    test-core.*              # core returns correct verdicts for sample commands
    test-adapters/           # per-adapter envelope/verdict tests (feed each host's stdin shape)
  README.md                  # multi-host install instructions
```

The current `claude-code/` and `scripts/` content maps to `adapters/claude-code/` + `core/` + `policies/`. The existing Claude Code path is preserved by refactoring, not rewriting.

## 8. The three adapters - concrete first version

### Adapter: Claude Code (exists - refactor to use core)
- Move `BLOCKED_PATTERNS` out of the 5 scripts into `policies/guardrails.yaml`.
- Replace the 5 scripts' matching logic with a call to `core/guard.sh`.
- Keep `settings.json` deny rules (static blocklist, layer 1) and `hooks.json` (layer 2) - emit both from the policy via `adapters/claude-code/emit-config`.
- No behavior change for existing users.

### Adapter: OpenAI Codex CLI (new)
- `adapters/codex/hook` reads stdin JSON, extracts `tool_input.command`, calls core.
- On deny: stdout `{"permissionDecision":"deny","message":"<reason>"}`. On allow: `{"permissionDecision":"allow"}`.
- Config: emit `~/.codex/hooks.json` with `PreToolUse`, matcher `Bash`, hook command = adapter path. Document the trust flow - users must review/trust the hook via `/hooks` (or use `--dangerously-bypass-hook-trust` for CI automation, with the security caveat noted).
- Optional: also wire `apply_patch` for future file-mutation rules.

### Adapter: Google Gemini CLI (new)
- `adapters/gemini/hook` reads stdin JSON, extracts `tool_input.command`, calls core.
- On deny: stdout `{"decision":"deny","reason":"<reason>"}` (or exit 2). On allow: exit 0.
- Config: emit `.gemini/settings.json` `hooks.BeforeTool` with matcher `run_shell_command`. Note that project-level hooks are fingerprinted (security model differs from user-level).
- Gemini also has a TOML policy engine (`~/.gemini/policies/`) with allow/deny/ask_user - out of scope for v1 (hooks are the right interception point for command-content rules; the policy engine is coarser-grained tool approval).

## 9. Out of scope for v1 (honest gaps - do not overclaim)

- **Four-point intervention model.** The Readiness Assessment describes input / tool-call / tool-response / output intervention. agent-guardrails today does **tool-call only** (pre-exec). Input filtering, PostToolUse (tool-response), and output filtering are NOT implemented. Codex and Gemini both support `PostToolUse`/`AfterTool` events, so the seams exist - but building those points is a separate workstream. The partner-network positioning should say "governs agent tool execution across Claude/Codex/Gemini," not "full four-point governance," until the other points ship.
- **Non-block severities (warn/log).** `severity: warn` requires a non-blocking verdict path. Claude Code's exit-2 is block-only; Codex `additionalContext` and Gemini's rewrite/`continue` paths could support warn, but they are not uniform. Defer.
- **Command rewriting.** Codex (`updatedInput`) and Gemini (`hookSpecificOutput.tool_input`) can rewrite tool input; Claude Code's exit-2 cannot (block only). Rewriting is a future capability, not v1.
- **Structured audit logging.** No `AgentRun`-style audit exists. A future `--audit` flag on the core could log decisions, but no host requires it today. Defer until a buyer does.
- **Non-CLI agent runtimes** (OpenAI Agents SDK, Vertex AI agent runtime, Azure AI Foundry). These are SDK-embedded runtimes, not CLIs with hook files - they require a different integration shape (library/middleware, not config emission). That is the bridge to the broader "production agent governance" vision and is a separate spec. v1 stays in the CLI domain where the three hosts have converged.

## 10. Implementation phases

| Phase | Scope | Outcome |
|---|---|---|
| **0 - refactor** | Extract `BLOCKED_PATTERNS` to `policies/guardrails.yaml`; add `core/guard.sh` reading it; Claude Code adapter calls core. No new hosts. | Duplication removed; single policy source of truth; Claude Code behavior unchanged. |
| **1 - Codex adapter** | `adapters/codex/` per Section 8. Test against real Codex CLI hook stdin. | agent-guardrails governs OpenAI Codex CLI. First non-Anthropic host. |
| **2 - Gemini adapter** | `adapters/gemini/` per Section 8. Test against real Gemini CLI hook stdin. | agent-guardrails governs Gemini CLI. Three-host coverage. |
| **3 - tests + CI** | Core verdict tests + per-adapter envelope/verdict tests; sample stdin fixtures per host. | The "no tests" gap closed; safe to ship multi-host. |
| **4 (future)** | PostToolUse point on Codex/Gemini; non-block severities; command rewriting; SDK-runtime bridge. | Toward the full four-point framework. Only after v1 proves the model. |

## 11. How this serves the partner-network strategy

- **OpenAI Partner Network (Select tier, "Agents" specialization):** agent-guardrails governing Codex CLI is a concrete OpenAI-ecosystem artifact. The OpenAI application can cite a shipped OpenAI adapter, not a Claude-only tool.
- **Google Cloud Partner Network (AI solution competency / Gemini Enterprise):** the Gemini CLI adapter is the Google-ecosystem equivalent.
- **Anthropic CPN:** the Claude Code adapter remains the Anthropic-native path (unchanged).
- **The moat:** "govern coding-agent tool execution across Claude Code, OpenAI Codex, Gemini CLI, GitHub Copilot, OpenCode, Hermes and Junie from one policy" is a real, verifiable, multi-vendor claim - not a positioning aspiration. agent-guardrails becomes the universal coding-agent guardrail layer, and the policy schema (not any vendor relationship) is the durable asset.

The one positioning rule that follows from Section 9: describe agent-guardrails as "governs agent **tool execution** across Claude/Codex/Gemini/Copilot/OpenCode/Hermes/Junie" today, and reserve "full governance framework / four-point intervention" for after Phase 4. Honesty here protects credibility with security buyers who will read the code.

---

## 12. December 2026 update: AI Hulud and the second enforcement plane

The original spec focused on one intervention point: intercepting an agent's shell command
before execution. The December 2026 AI Hulud campaign showed that a second, higher-precedence
plane exists: **the host reading repository-scoped agent/editor configuration**. `SessionStart`
hooks and VS Code folder-open tasks run before any pre-tool decision. A `PreToolUse` adapter
cannot see them.

The implementation therefore adds, alongside the original pre-tool adapter contract:

1. **A pre-open scanner** (`agent-guard scan`) covering Claude/Codex/Gemini/Cursor/VS Code/MCP/
   devcontainer/workflow/loader config. This is the only control that runs before the host
   parses and executes the configuration. It is a denylist with explicit limits.
2. **A validated installer** (`agent-guard install`) that only writes the guard's own hook and
   deny rules, refuses targets with critical findings, backs up and writes atomically. The old
   "agent reads repository JSON and merges it into user settings" flow is removed.
3. **Credential-read and config-write guards** in the hook, because prompt injection can make
   the agent read secrets or rewrite its own guardrail config.
4. **A machine audit and incident runbook** for the AI Hulud staging directory, history
   markers and the reported token-revocation destructive trap.

This is an extension of the adapter contract, not a replacement: the Claude/Codex/Gemini/
Copilot/OpenCode/Hermes/Junie pre-tool adapters still parse the host envelope and translate
the verdict, and the shared command policy still evaluates the canonical command. Every
supported host now uses exit code 2 as the fail-closed deny verdict (OpenCode's plugin wraps
that exit code and throws). Host-adapter authors should also wire
the scanner into their pre-open/trust flow if the host exposes one, and should not treat a
pre-tool hook as protection against pre-trust configuration execution.

Phases added after the original table:

| Phase | Scope | Outcome |
|---|---|---|
| **5 - pre-open config gate** | Scanner, fixtures, CI, docs | Known AI Hulud/editor config poisoning detected before open |
| **6 - validated install and machine audit** | Safe install, `audit`, incident runbook | No agent-driven config merge; IOC triage without using the suspect token |
| **7 - native host install adapters** | Emit Codex/Gemini settings and verify on all OSes | Three-host install story |
| **8 - broad host and IDE coverage** | Copilot CLI/VS Code/JetBrains, OpenCode V1/V2, Hermes, Junie; scanner for agent/plugin/instruction surfaces | Seven-host hook/install coverage; IDE harness routing documented; scanning is broader than hook enforcement |
