# Architecture

**Status:** Implemented in Rust as of 2026-12-15
**Audience:** maintainers, security reviewers, host-adapter authors
**Related:** [threat model](threat-model.md), [security review](security-review-2026-12.md), [adapter spec](adapter-spec.md), [incident response](incident-response.md)

## 1. Design brief

The repository began as a Claude Code `PreToolUse` hook pack: six bash scripts, a
`permissions.deny` list, and a README that asked the agent to read and merge those files
into the user's settings. That design handled one class of agent-initiated destructive
commands. It did not answer the 2026 question:

> What happens when the **repository's own configuration** executes code before the agent
> proposes a tool call, and the install instructions themselves tell an agent to merge
> untrusted JSON into the place that executes code?

The architecture was re-thought around five decisions:

1. **There are two enforcement planes, not one.** Pre-tool policy (agent actions) and
   pre-open configuration trust (what the host will execute on session start). The second
   plane cannot be enforced by `PreToolUse`; it is enforced by scanning before the repo is
   opened and by never letting the agent install untrusted configuration.
2. **Make the trusted computing base small and portable.** One Rust binary, compiled with
   the policy embedded, no runtime script dependencies, no network, no auto-update. It runs
   identically on Windows, Linux and macOS.
3. **Model repository config as executable code.** Scan hooks, rules, tasks, MCP servers,
   devcontainer commands, workflows and `.github` loaders. Do not rely on a command blocklist
   alone.
4. **Deny the agent's ability to rewrite its own guardrails.** Sensitive config
   writes are a first-class pre-tool denial, not a documentation request.
5. **Make installation a validated transaction, not a prompt.** Read the target, validate
   it, refuse critical findings, merge only the guard's own configuration, back up, write
   atomically. The agent is not in the loop.

## 2. Component map

```
                       ┌──────────────────────────────────────────┐
                       │              agent-guard                 │
                       │              (one binary)                │
                       └──────────────────────────────────────────┘
                            │             │             │
              ┌─────────────┘             │             └─────────────┐
              ▼                           ▼                           ▼
      ┌───────────────┐          ┌─────────────────┐          ┌────────────────┐
      │    scan       │          │      hook       │          │    install     │
      │ project/CI    │          │ PreToolUse      │          │ human-run      │
      │ pre-open gate │          │ stdin -> verdict│          │ validate+merge │
      └───────┬───────┘          └───────┬─────────┘          └───────┬────────┘
              │                          │                            │
              │ uses                     │ uses                       │ uses
              ▼                          ▼                            ▼
      ┌──────────────────────────────────────────────────────────────────────────┐
      │                          library modules                                 │
      │  hooksense  (config semantics + detectors)   policy  (embedded command)  │
      │  guard      (credential/config-write decisions)                           │
      │  audit      (machine IOCs + global config)                                │
      └──────────────────────────────────────────────────────────────────────────┘
              │
              ▼
      ┌──────────────────────────────┐
      │ policies/guardrails.json     │  source of truth at build time
      │  command_rules[]             │  compiled into binary via include_str!
      │  claude.permissions_deny[]   │  also rendered to claude-code/settings.json
      └──────────────────────────────┘
```

### 2.1 `policy` — command policy engine

- Loads `policies/guardrails.json` at build time (`include_str!`) and compiles regexes once
  per process.
- Preserves the original terraform/database/prisma/kubernetes/cloud/git rules and adds the
  AI Hulud loader, download-and-exec, credential-read, config-write, and persistence rules.
- Evaluates raw input plus normalized candidates: shell line continuations and newlines,
  quotes, `$IFS`, and Windows caret escapes. Every candidate can only add a match; the raw
  command is always evaluated, so no previously blocked pattern is lost.
- Returns the first blocking rule. It is a policy filter, not a shell AST. See the threat
  model for the inherent limits.

### 2.2 `hooksense` — configuration semantics and detection

- `collect_hooks` parses the real hook shapes (Claude/Codex/Gemini/Junie nested `hooks`
  arrays, Copilot direct command entries, legacy `hook` strings, CamelCase/PascalCase event
  aliases) and only treats event names as events inside a `hooks` object or as direct
  top-level event keys. This prevents a `.mcp.json` server named `setup` from being confused
  with a `Setup` event. Copilot `bash`/`powershell`/`exec` + args fields are analyzed too.
- Detectors cover: download/pipe-exec, encoded payloads, inline Node/Python, package
  installation, credential paths, config-write tokens, git-hook pivots, `.github/` scripts,
  and known IOCs.
- Severity logic distinguishes:
  - **Critical** pre-trust SessionStart executing code, `.github` loader scripts, known IOCs,
    download/exec in a lifecycle hook, credential+network in a hook, cursor `alwaysApply`
    execution, folder-open VS Code tasks, workflow poisoning, project MCP server executing a
    loader-shaped command, devcontainer commands.
  - **High** credential access without network, project SessionStart with non-`startup`
    matcher, config writes in a hook, package installs in hooks, large `.github` scripts.
  - **Medium/Low/Info** review prompts and legacy-guard notices, so the default `--fail-on
    high` is not drowned in noise.
- Referenced scripts are read only when repo-relative and inside the root; symlinks are
  refused. The read prefix is capped at 256 KB and config files at 4 MB.

### 2.3 `scan` — project scanner

- Enumerates Claude, Codex, Gemini, Copilot, OpenCode, Hermes, Junie, Cursor, VS Code, MCP,
  devcontainer, instruction, workflow and `.github` loader locations. That includes
  `.github/hooks/**`, `.github/agents/**`, `.github/copilot-instructions.md`,
  `.github/instructions/**`, `.opencode/**`, `.junie/**`, `.hermes/**`, and Copilot/Codex
  user policy directories. Root-level by default (where hosts load config); `--recursive`
  for monorepos.
- Refuses to follow symlinks and checks that resolved paths remain inside the scan root.
- Parses JSON/JSONC (comments and trailing commas), with a raw-IOC fallback for unparseable
  configs.
- Git history check is read-only and bounded: `git log --all --grep=<marker> -n 20`, plus a
  local `core.hooksPath` check. It does not checkout, fetch, or execute anything.
- Output is stable-severity-sorted; `--json` is intended for CI/pre-commit integrations.

### 2.4 `guard` — host-agnostic pre-tool decisions

- Host envelopes: Claude/Codex/Gemini/Hermes/Junie snake_case, Copilot `toolName`/`toolArgs`
  with `filePath`, and OpenCode plugin envelopes. Tool classification is semantic
  (shell/read/write/apply) and intentionally broad rather than hardcoded to one vendor's
  names; an unfamiliar shell-like tool still goes through policy. Classification is additive:
  an ambiguous tool gets every applicable check.
- Shell calls go through the command policy.
- Read-like calls resolve `~`, `$HOME`, host config env overrides and canonical targets;
  credential paths are denied, including `.claude/.credentials.json`, `.codex/auth.json`,
  `.gemini/oauth_creds.json`, OpenCode's `auth.json`, Hermes `.env`/`auth.json`,
  `.copilot/config.json`, Junie auth files, `.env`, and classic cloud/SSH stores. `.env`
  templates are allowed.
- Write-like calls are denied for executable agent/editor config and credential stores,
  including `.github` hooks/agents/instructions, OpenCode plugins/config, Hermes
  config/plugins, Junie config and Codex/Gemini settings. Workflow writes are screened for
  IOCs.
- Bash credential rules include bare/relative `.env`, `.npmrc`, `.netrc`, `.git-credentials`
  and private-key names, `cp`/`source`/command substitution/glob variants, secret
  `printenv`, and Claude transcript/file-history paths. Direct reads of those transcript
  stores are denied. `grep -r` and package scripts that open a secret without naming it
  remain the host sandbox's job, not the hook's.
- Codex `apply_patch` is parsed for `*** Add/Update/Delete File:` and unified-diff headers.
- Self-protection: agent-run `agent-guard install`/`render-claude-settings`, writes to the
  running executable, and direct shell overwrite/delete/redirect of the guard binary are
  denied. Shell config rules also reject deletion/chmod of agent config directories, direct
  `.github` script execution, `cd .github && node`, and download-then-exec. The current
  executable path is resolved at runtime, so renamed binaries are still protected from
  direct writes.
- Anything unrecognized is allowed (the host may call the hook for many tools); malformed or
  oversized hook input is denied. This is fail-closed at the adapter edge, not fail-open.

### 2.5 `install` — validated per-host merge

1. Resolve target by host: Claude `settings.json`, Codex `hooks.json`, Gemini
   `settings.json`, Copilot `hooks/agent-guard.json`, OpenCode `plugins/agent-guard.ts`,
   Hermes `config.yaml`, or Junie `config.json`, at the host's project/global location.
   Hermes and Junie are user-level; project-scope installs are rejected.
2. Refuse symlinked targets.
3. If the target exists, scan it in the appropriate project/global scope. If there are critical
   findings, refuse unless `--force`; high findings are printed as warnings. A non-agent-guard
   OpenCode plugin target is refused unless `--force`.
4. Preserve existing keys and hooks. For Claude, merge the embedded `permissions.deny`
   list; for JSON hosts, merge the host's nested or direct hook entry; for OpenCode, generate
   the V2 plugin by default (V1 via `--opencode-api v1`); for Hermes, conservatively append or
   merge a `pre_tool_call` shell hook into the YAML block and set `fail_closed: true`.
   Copilot files get `version: 1`; `disableAllHooks` is cleared where it would suppress the
   guard.
5. The hook command is an **absolute path** to the running binary. Codex/Copilot/Junie hooks
   use exit 2 (Junie sets `blockOnError` for fail-closed behavior); Hermes sets
   `fail_closed: true`; OpenCode wraps the binary in its `tool.execute.before` hook and
   throws on any non-zero result.
6. If nothing changed, do not rewrite. Otherwise copy a timestamped backup, write to a temp
   file in the same directory, fsync, and rename (atomic on Unix; `MoveFileEx` replace on
   Windows).
7. Dry run prints the would-be config without writing.

The installer deliberately does not copy or merge repository hooks/scripts. It is the
anti-thesis of the old "read this repo and merge settings into your home directory" prompt.

### 2.6 `audit` — machine check

- Global Claude/Codex/Gemini/Copilot/OpenCode/Hermes/Junie config, user hook/plugin
  directories, VS Code/Cursor user `tasks.json`, managed Claude Code settings, Copilot/Codex
  policy hook directories, and Hermes profile configs.
- Claude Code's plaintext `~/.claude/projects` and `~/.claude/file-history` stores
  (`privacy.claude-transcript-store`), plus an explicitly long `cleanupPeriodDays`
  (`settings.cleanup-period`). These are data-retention findings, not AI Hulud indicators.
- Loader staging directories: `~/.cheopis`, `~/.config/cheopis`, platform app-data variants.
- Shell and git startup files for IOCs/persistence.
- Never walks the whole home tree; never uses the suspect GitHub token to check GitHub.
  GitHub-side checks are documented for a clean device.

### 2.7 `main` — CLI

Commands: `scan`, `audit`, `hook --host`, `install`, `render-claude-settings`, `version`,
`help`. Human output is line-oriented and color-free; `--json` is stable enough for CI. Exit
codes are documented in `--help`. Finding evidence is whitespace-collapsed, length-bounded
and passed through a credential redactor before output.

## 3. Why Rust

The rewrite is justified by portability, testability and the size of the trusted computing
base—not by performance:

| Concern | Bash + jq (old) | Rust (new) |
|---|---|---|
| Windows | Not supported (needs POSIX shell/jq) | One native binary |
| Runtime dependencies | `bash`, `jq`, coreutils, `grep` | None beyond OS libraries |
| Testability | No tests; logic duplicated across six files | Unit + integration tests, inert fixtures, CI matrix |
| Parsing | `jq` + line grep; JSON structure lost | Typed JSON traversal; comments/JSONC; hook shape awareness |
| Fail-closed | Missing `jq` blocks with exit 2; other errors can allow | Parse/size errors deny at the adapter |
| Policy source | Six hardcoded arrays | One embedded JSON file with drift test |
| Install | Agent merges untrusted JSON | Human-run validated transaction with backup |
| Cross-platform paths | POSIX assumptions | `Path` APIs, platform home detection, forward-slash hook command |

Dependencies are intentionally two runtime crates: `serde_json` and `regex` (plus `tempfile`
as a dev-dependency). No network, no telemetry, no auto-update. Release profile uses LTO,
single codegen unit, panic=abort and stripping to keep the binary small.

The legacy bash guards remain in `claude-code/scripts/` for existing installs and are
recognized by the scanner as legacy. New installs should use the Rust binary.

## 4. Cross-platform strategy

- **Paths:** `std::path`, platform-specific home resolution (`HOME`; `USERPROFILE` /
  `HOMEDRIVE`+`HOMEPATH` on Windows), lexical normalization plus canonicalization for
  symlink checks.
- **Hook commands:** absolute executable path, double-quoted; on Windows backslashes are
  normalized to forward slashes so the command is valid in PowerShell, cmd and Git Bash.
  Claude Code's hook shell defaults to bash (Git Bash on Windows when present) or PowerShell
  on Windows when Git Bash is absent; a direct absolute executable works in either form.
- **File writes:** temp file in the target directory + rename; replacement semantics are
  documented for both Unix and Windows.
- **No shell execution** for scanning, audit or install. The only subprocess is an optional
  read-only `git` invocation for history/config checks; absence of `git` is a note, not a
  failure.
- **Tests/CI:** the GitHub Actions matrix covers `ubuntu-latest`, `macos-latest` and
  `windows-latest` with `cargo test`, clippy, fmt check and a self-scan.
- **Known limitations:** host hook semantics differ (Codex/Copilot trust review, timeouts,
  policy directories). Hermes/Junie are user-level. OpenCode V1/V2 plugin APIs differ. The
  YAML/TOML host parsers are deliberately conservative and flag ambiguous layouts for manual
  review. JetBrains Junie IDE hook parity is not independently verified; the reviewed Junie
  hook docs are for Junie CLI. The legacy `.sh` guards are POSIX-only.

## 5. Host adapter contract (implemented and future)

| Host | Event/tool shape | Scanner coverage | Hook adapter | Install |
|---|---|---|---|---|
| Claude Code | `PreToolUse` / all tools; nested `hooks` settings | Yes | Yes | Yes |
| OpenAI Codex CLI | `PreToolUse` / `Bash`, `apply_patch`, MCP; config.toml or hooks.json | Yes | Yes (`--host codex`) | Yes |
| Google Gemini CLI | `BeforeTool` / `run_shell_command`, file tools | Yes | Yes (`--host gemini`) | Yes |
| GitHub Copilot CLI | `preToolUse` / `toolName`+`toolArgs`; user/repo hooks, plugins, policy | Yes | Yes (`--host copilot`) | Yes |
| VS Code Copilot agent mode | Shared Copilot harness; Claude/Codex harnesses too | Yes (workspace MCP/tasks/hooks) | Yes via chosen harness | Yes per harness |
| GitHub Copilot in JetBrains | Copilot CLI/Codex/Claude providers | Yes (workspace MCP/hooks) | Yes per provider | Yes per provider |
| OpenCode | `tool.execute.before` plugin; V2/V1 | Yes (plugins/config/MCP/package) | Yes (`--host opencode`) | Yes (V2 default) |
| Hermes | `pre_tool_call` shell hook | Yes (config/plugins/MCP/profiles) | Yes (`--host hermes`) | Yes (user level) |
| JetBrains Junie CLI | `PreToolUse` user hooks | Yes (config/extensions) | Yes (`--host junie`) | Yes (user level) |
| Cursor | rules, MCP; editor folder-open tasks | Yes | N/A (no shell hook contract) | N/A |
| VS Code generic tasks/devcontainers | folder-open tasks, lifecycle commands | Yes | N/A | N/A |

For hosts without a pre-tool hook contract, the pre-open scanner and editor-config hardening
are the available controls. Cursor `.cursor/rules` poisoning is a prompt-level instruction;
blocking it requires editor-level trust controls plus the scanner.

## 6. Policy and threat-intel update process

1. Update `policies/guardrails.json` (or, for IOCs in the scanner/audit, the relevant
   constant/regex) in a reviewed change.
2. Add a regression case to `src/policy.rs` or `tests/ai_hulud.rs`. Use inert marker strings;
   never commit a working loader.
3. `cargo test`, `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check`.
4. Regenerate `claude-code/settings.json` from `claude.permissions_deny`; the sync test fails
   if they drift.
5. Reinstall with `agent-guard install --scope global` / `--scope project` so existing
   settings receive the new deny list and hook path.
6. Release; users must update. The tool does not auto-update, by design.

## 7. Failure modes and operational behavior

| Condition | Behavior |
|---|---|
| Hook JSON is malformed, empty, or >2 MB | Deny: exit 2 with a reason (the shared fail-closed verdict for all hosts) |
| The Rust process panics while handling a hook | Panic hook emits a deny and exits 2; never a host-default fail-open error |
| Hook binary missing | Host reports hook failure; the guard is not silently absent by design—verify installation |
| Policy regex fails to compile | Build/test failure for maintainers; the embedded policy is validated at startup |
| Config is unparseable | Scanner reports Medium and still does raw IOC checks; install refuses invalid JSON |
| Config is a symlink or resolves outside root | Scanner reports High; install refuses symlink |
| Existing config has critical findings | Install refuses unless `--force`; `--force` still backs up |
| Target settings already up to date | No write, no backup |
| `git` unavailable | History scan skipped with a note |
| Large config/script | Bounded read; size itself is a finding where suspicious |
| Repository has a nonstandard/unknown hook shape | Not detected by structural rules; IOC/raw checks may still catch known markers. This is a denylist limit |

## 8. Future work (prioritized)

1. **Git and CI gates.** Installable `pre-commit` / `post-checkout` / `post-merge` hooks and
   a reusable CI workflow that run `agent-guard scan`. Post-checkout scanning is the closest
   in-repo control to the pre-open gate and catches poisoned pulls before the next agent open.
2. **Validate host installers against real runtimes.** Exercise Claude, Codex, Gemini,
   Copilot CLI/VS Code/JetBrains, OpenCode V1/V2, Hermes and Junie on all three OSes; verify
   trust-review flows and IDE Junie/Claude hook behavior. Keep the Claude path stable.
3. **Managed/enterprise deployment.** A signed, centrally managed settings policy and a
   machine-wide hook path. This solves the "developer can disable local guardrails" problem.
4. **Trust store for reviewed hooks.** Allow a user to approve a specific hook by content
   hash stored outside the repository, not by path. Never accept a repo-committed allowlist.
5. **OS-level egress and sandbox integration.** A command policy cannot stop an already
   executing loader. Guidance for firewall/DNS allowlists, devcontainers, and agent sandbox
   modes would provide stronger containment.
6. **Signed releases and provenance.** Reproducible builds/checksums/signing for the binary;
   publishing through a package manager with a verification story.
7. **Session-start detection hook (optional).** A global `SessionStart` hook that runs the
   scanner can raise an alarm and, where the host supports blocking, deny the session. It is
   not a substitute for the pre-open gate because other hooks may run before or concurrently
   with it; it is detection, not prevention.
8. **Audit logging.** Structured local decision logs for enterprise forensics, with explicit
   redaction and retention controls. Deferred until a concrete consumer exists.

## 9. Staff-level trade-offs

- **We do not attempt to make `PreToolUse` cover SessionStart.** That is structurally
  impossible. Trying to invent a hook that "beats" the malicious hook would give users a
  false sense of prevention. The honest architecture is a pre-open gate plus host patching
  and isolation.
- **We do not make the scanner an allowlist.** Allowlisting repository hook files creates a
  bypass (path-based trust) and high maintenance. A denylist with reviewed IOCs and strict
  install is more honest and more usable. Future content-hash trust stores are additive.
- **We do not auto-update or auto-fetch threat intel.** Those behaviors add a new supply
  chain to the security tool. Updates are reviewed releases.
- **We keep legacy bash.** Removing it would break existing users and lose the simple
  per-domain scripts; keeping it costs little as long as it is not the recommended path.
  The scanner treats it as a recognized legacy install, not as poison.
- **We accept some false positives** (e.g. project `SessionStart` hooks that are benign,
  large `.github` scripts, `.env` reads) at the high/critical thresholds because the cost of
  a missed pre-trust execution is much higher. Users can review findings; they cannot undo
  a wiper.
- **Self-protection is not a sandbox.** Blocking direct agent writes to the guard binary and
  config stores closes obvious self-disable paths, but a determined agent with shell access
  can still use build tools or path aliases to replace a user-writable binary. We document
  that instead of claiming the hook is unbypassable.
- **Credential-read coverage is not a filesystem boundary.** The hook blocks 10 of the 12
  public secret-read probes; `grep -r` and `npm test` open files without naming them, and the
  host's own telemetry/transcript writes are outside PreToolUse. The host sandbox and
  retention settings are required for those cases. See
  [claude-code-data-exposure.md](claude-code-data-exposure.md).
