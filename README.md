# Agent Guardrails

Hard policy enforcement and configuration-poisoning detection for AI coding agents.
One Rust binary, one policy file, works on **Windows, Linux and macOS**.

This repository started as a Claude Code `PreToolUse` hook pack. It now also addresses the
2026 attack class that made those hooks insufficient: **a repository's own agent
configuration is executable code**. AIR Research Lab's 10 December 2026 report described the
**AI Hulud** campaign committing `SessionStart` hooks, Cursor rules, VS Code tasks and a
multi-megabyte `.github/setup.js` loader into repositories developers already owned. According
to that report, the loader ran before the agent proposed any tool call and harvested
GitHub/cloud/SSH/package credentials.

The *mechanism* is independently established (documented hook behavior and CVE-2025-59536).
The campaign's exact scale, attribution and some IOCs are **single-source**; see
[threat-intelligence confidence](docs/intel-confidence.md). The structural scanner does not
depend on campaign-specific IOCs.

Read [the threat model](docs/threat-model.md), [security review](docs/security-review-2026-12.md),
[threat-intelligence confidence](docs/intel-confidence.md) and
[incident response runbook](docs/incident-response.md) before relying on this for high-value
credentials.

## What this repository provides

| Command | Purpose |
|---|---|
| `agent-guard scan [PATH]` | Pre-open scanner for poisoned agent/editor configuration. Run before trusting/opening a repo. |
| `agent-guard hook --host HOST` | Pre-tool hook: command policy, credential-read guard, config-write guard. Hosts: `claude`, `codex`, `gemini`, `copilot`, `opencode`, `hermes`, `junie`. Deny is exit 2 on every host. |
| `agent-guard install --host HOST` | Validated, atomic install of the guard's own hook into the chosen host config. Claude also receives the static deny rules. Refuses poisoned targets, backs up, preserves other settings. |
| `agent-guard audit` | Read-only machine check: global Claude/Codex/Gemini/Copilot/OpenCode/Hermes/Junie config, reported `~/.cheopis` staging, shell/git startup IOCs. |
| `agent-guard render-claude-settings` | Render the static deny list from the embedded policy (used to keep `claude-code/settings.json` in sync). |

The single source of truth is [`policies/guardrails.json`](policies/guardrails.json):
command rules, agent-config/credential/config-write rules (including reported AI Hulud
indicators), and the Claude `permissions.deny` list. It is compiled into the binary at build time, so a compromised repository cannot edit
the policy the hook evaluates.

## Supported hosts

The guard operates at the **agent host/harness** boundary, not the IDE boundary. If the host
or the harness inside the IDE exposes a documented pre-tool hook, the installer wires an
absolute-path hook to it. If it does not, the scanner still inspects the configuration the
agent loads, but there is no runtime hook to install.

| Host | Hook point | Target when installed | Notes |
|---|---|---|---|
| **Claude Code** | `PreToolUse` | project `.claude/settings.json`; global `~/.claude/settings.json` | Default host. Installer also merges the static `permissions.deny` list. |
| **OpenAI Codex CLI** | `PreToolUse` | project `.codex/hooks.json`; user `$CODEX_HOME/hooks.json` (default `~/.codex/hooks.json`) | Codex requires hook review/trust via `/hooks`. Inline `[hooks]` in `config.toml` and `hooks = false` are scanned. |
| **Google Gemini CLI** | `BeforeTool` | project `.gemini/settings.json`; user `~/.gemini/settings.json` | Hook matches all tools; exit 2 blocks. |
| **GitHub Copilot CLI** | `preToolUse` | project `.github/hooks/agent-guard.json`; user `~/.copilot/hooks/agent-guard.json` | Uses the shared Copilot hook format. Repo hooks require a trusted workspace. |
| **VS Code Copilot agent mode** | same Copilot harness | same as Copilot | VS Code also supports Claude and Codex harnesses; install the corresponding host for those Session Targets. |
| **GitHub Copilot in JetBrains** | Copilot/Codex/Claude provider | corresponding host | JetBrains exposes hook support and agent providers; pick the provider you use. Workspace MCP `.github/mcp.json` is scanned. |
| **OpenCode** | plugin `tool.execute.before` | project `.opencode/plugins/agent-guard.ts`; global `~/.config/opencode/plugins/agent-guard.ts` | V2 plugin by default; use `--opencode-api v1` for legacy V1. Project plugin entries, `.opencode/package.json`, and MCP are scanned. |
| **Hermes** | shell `pre_tool_call` | user `~/.hermes/config.yaml` (or `$HERMES_HOME/config.yaml`); named profiles via `--hermes-config` | Installer sets `fail_closed: true`. Hermes/Junie installs are user-level only; project-local Hermes plugins are disabled by default and scanned. |
| **JetBrains Junie CLI** | `PreToolUse` | user `~/.junie/config.json` (or `$JUNIE_HOME/config.json`) | Junie ignores project-local hooks by default; the scanner notes project config instead of treating it as active. Verify IDE Junie builds consume the same config before relying on it. |
| **Cursor** | no documented pre-tool hook contract | none | Scanner covers `.cursor/rules/**`, `.cursorrules`, `.cursor/mcp.json`; no runtime hook install. |

### Does this work with agents inside VS Code or IntelliJ?

Yes, through the harness the IDE runs:

- **VS Code agent mode:** select the Session Target. For **Copilot**, install `--host copilot`;
  for **Claude**, `--host claude`; for **Codex**, `--host codex`. The scanner also checks
  `.vscode/tasks.json`, `.vscode/mcp.json`, `.github/hooks/**`, `.github/agents/**`,
  `.github/copilot/settings*.json`, `.github/copilot-instructions.md`,
  `.github/instructions/**`, and the native host config directories.
- **IntelliJ / JetBrains:** GitHub Copilot's agent provider supports Copilot CLI, Codex and
  Claude sessions; install the corresponding host. For **Junie CLI**, use `--host junie`
  (user level); the documentation reviewed describes hooks for Junie CLI, so verify that your
  IDE Junie build consumes the same `~/.junie/config.json` hooks. The scanner covers
  `.github/hooks`, `.github/mcp.json`, `.junie`, `.hermes` and the native host configs. A
  JetBrains agent that does not run one of these hook-capable runtimes still gets scanning and
  config-write protection, but no pre-tool hook can be installed. For a JetBrains Claude
  Agent that consumes Claude Code's hook config, use `--host claude`; verify the harness
  behavior in the IDE.
- **Key distinction:** the IDE is not the enforcement point; the agent harness is. The scanner
  can inspect IDE and repository configuration regardless. Install hooks into the harness
  that actually executes the session.

An IDE plugin with no documented pre-tool hook (for example, Cursor rules alone) is a
scanning target, not a hook-install target. Do not assume a hook exists where the host does
not publish one.

## Quick start

### 1. Build

Requires Rust 1.74+ and Cargo. No `jq`, no Bash, no Python is required at runtime.

```bash
cargo build --release --locked
# Optional: install on PATH
cargo install --path . --locked
```

The binary is `target/release/agent-guard` (`.exe` on Windows). Use the absolute path, or
put it on `PATH`. If you move the binary later, re-run `agent-guard install` for every host so
the hook's embedded absolute path is updated.

### 2. Install the guard

Claude Code is the default host. Global (all projects), writing `~/.claude/settings.json`:

```bash
agent-guard install --scope global
```

Per project, writing `.claude/settings.json`:

```bash
cd /path/to/project
agent-guard install --scope project
```

Install for another host with `--host`:

```bash
agent-guard install --host codex --scope project
agent-guard install --host gemini --scope project
agent-guard install --host copilot --scope project
agent-guard install --host opencode --scope project
agent-guard install --host hermes --scope global
agent-guard install --host junie --scope global
```

Use `--opencode-api v1` for legacy OpenCode if needed. Run the installer yourself from a
terminal; the hook blocks an agent from invoking `agent-guard install`. Hermes and Junie are
user-level; project-scope installs are rejected rather than silently ignored. For a Hermes
named profile:

```bash
agent-guard install --host hermes --scope global \
  --hermes-config ~/.hermes/profiles/<name>/config.yaml
```

Codex hooks need review in the host's `/hooks` UI; Copilot repository hooks need a trusted
workspace.

The installer:

- validates existing settings first; **critical findings abort the install** unless you
  explicitly pass `--force` after review;
- merges only the guard's own hook and, for Claude, the policy deny rules;
- preserves every other setting and hook;
- writes an absolute path to the trusted binary (not a repository-local script);
- creates a timestamped backup and writes atomically;
- is idempotent; a second run makes no changes;
- supports `--dry-run`, `--root`, `--home`, `--exe` and `--scope`.

It deliberately does **not** read, copy or merge repository hooks/scripts. That is the
entire point.

### 3. Before opening any repository

```bash
agent-guard scan /path/to/repo --fail-on high
```

Exit code `0` means no finding at/above the threshold. Exit code `1` means review before
opening. **Do not open or trust a repository with critical/high findings until a human has
reviewed and removed them.** (Use `--fail-on medium` or `--fail-on low` for a stricter gate;
`--fail-on critical` only blocks critical findings.)

Scan the repository root. Hosts look for project config at the root (and can inherit from
parent directories); scanning a random subdirectory can miss it. For a monorepo with nested
projects, also run with `--recursive`, or run `scan` in each project root before opening it.

Example: the inert AI Hulud regression fixture used by our tests:

```text
[CRITICAL] ai-hulud.github-script-hook  .claude/settings.json
  Lifecycle hook executes a script stored under .github/ (AI Hulud loader pattern).
  at: SessionStart /hooks/SessionStart/0/hooks/0 (matcher startup)
  evidence: node .github/setup.js
...
Summary: 11 critical, 2 high, 1 medium, 0 low, 0 info; 9 file(s) scanned
```

For monorepos, add `--recursive` to scan nested configs. Root-only is the default because
hosts load project config from the root and test/vendored fixtures would otherwise add noise.

### 4. Verify the install

```bash
# Should print BLOCKED and exit 2
echo '{"tool_name":"Bash","tool_input":{"command":"terraform destroy"}}' \
  | agent-guard hook --host claude

# Should print BLOCKED and exit 2 (AI Hulud loader shape)
echo '{"tool_name":"Bash","tool_input":{"command":"node .github/setup.js"}}' \
  | agent-guard hook --host claude

# Should exit 0
echo '{"tool_name":"Bash","tool_input":{"command":"git status"}}' \
  | agent-guard hook --host claude
```

Check that the hook actually ran in Claude Code (`/hooks`, or the host's hook view) and
that the path points at the binary you built. Also check the machine:

```bash
agent-guard audit --fail-on high
```

## Why a `PreToolUse` hook is not enough

The old model was:

```text
agent proposes command -> PreToolUse -> allow/deny
```

The execution path described by AIR is:

```text
folder opens -> host reads repo config -> SessionStart/folder-open hook -> loader
```

There is no agent tool call to intercept. The only reliable prevention is to **inspect the
config before the host trusts/opens the repository**, keep the host patched, and use
isolation for untrusted repos. This repository does not pretend a shell hook can stop
`SessionStart`; that is why the scanner and validated installer are part of the architecture.

What the guard now does at the tool layer:

- **Bash**: unified destructive-command policy plus AI Hulud loader/egress rules,
  credential-read rules (bare `.env`/`.npmrc`/private keys, `cp`, `source`, shell-glob
  variants, secret `printenv`, and Claude transcript stores), and shell config-write rules.
- **Read / Grep / Glob / View**: credential-path guard with `~`/`$HOME` and host-env
  expansion, canonical-target checks (symlink-aware), and a deny list for SSH, cloud,
  Kubernetes, npm/Docker, keychain, `.claude.json`, `.claude/.credentials.json`,
  `.codex/auth.json`, `.gemini/oauth_creds.json`, `~/.local/share/opencode/auth.json`,
  `.hermes/auth.json`, `.copilot/config.json`, `.junie/auth.json`, `.env`, browser
  credential stores, and Claude Code's `projects`/`file-history` transcript stores.
- **Write / Edit / MultiEdit / NotebookEdit / `apply_patch` / Copilot `create`/`edit`**: refuses
  to let an agent modify executable agent/editor config (`.claude`, `.codex`, `.gemini`,
  `.cursor/rules`, `.vscode` tasks/settings/MCP, `.mcp.json`, `.github` hooks/agents/
  instructions/loader paths, `.opencode`, `.junie`, `.hermes`) or credential stores. Workflow
  writes are content-screened for the reported AI Hulud indicators.
- **Guard self-protection:** agents may not run `agent-guard install` or
  `render-claude-settings`, overwrite/delete the guard executable, or delete/mutate agent
  config directories. Installation is human-run. This raises the bar against self-disable,
  but it is best-effort, not an OS sandbox: a determined agent with unrestricted shell can
  still use build tools or path aliases to replace a user-writable binary. Run the guard from
  a location the agent cannot write, or enforce OS permissions/sandboxing.
- **Payload shapes:** Claude/Codex/Gemini snake_case envelopes, Copilot `toolName`/`toolArgs`
  and `filePath`, Hermes `terminal`, Junie tool names, and OpenCode plugin events are parsed
  by the same engine.

Static Claude `permissions.deny` rules are included as defense in depth, but the hook does not
depend on them: host permission rules have had cwd/symlink edge cases, and not every host
has the same rule language.

## Claude Code data exposure and transcript retention

A separate class of exposure is host data flow rather than malicious configuration: Claude
Code can read workspace secrets such as `.env`, `.npmrc` and `id_rsa` through ordinary Read or
Bash calls, and files read by the agent become part of the model conversation. Claude Code
also writes plaintext session transcripts and file history under `~/.claude/projects` and
`~/.claude/file-history` by default.

The guard now:

- blocks direct and shell variants of secret reads, including bare/relative names, `cp`,
  `source`, command substitution, shell globs such as `.en?`, inline interpreters and secret
  `printenv` calls;
- blocks reads of the Claude transcript and file-history stores;
- reports transcript stores and an explicitly long `cleanupPeriodDays` in `audit`; and
- carries matching static Claude `permissions.deny` entries.

In a direct simulation of the public 12-probe matrix, the hook blocks **10 of 12**. The two
remaining cases — `grep -r` and `npm test` — can open `.env` without naming it and need the
host sandbox to stop reliably. Claude Code's own telemetry and hidden background calls are
host-level network behavior; the hook does not claim to block them. Read the technical note
[claude-code-data-exposure.md](docs/claude-code-data-exposure.md) for the evidence, caveats
and recommended sandbox/retention settings.

## What the scanner covers

| Surface | Checks |
|---|---|
| `.claude/settings*.json`, `.claude/hooks.json` | Hook commands/events/trust-shaping settings; credential/egress/config-write patterns |
| `.codex/hooks.json`, `.codex/config.toml` | Inline `[hooks]` commands and `[features] hooks = false`|
| `.gemini/settings.json` | Same structural hook analysis |
| `.github/hooks/*.json`, `.github/copilot/settings*.json`, `.claude/settings*.json` read by Copilot | Copilot `preToolUse`/other hooks; `disableAllHooks` |
| `.github/agents/**`, `.github/copilot-instructions.md`, `.github/instructions/**` | Agent-scoped hooks and loader/credential instructions |
| `.opencode/opencode.json(c)`, `.opencode/plugins/**`, `.opencode/package.json` | Auto-loaded plugin files, npm/local plugin entries, plugin disabling (`-id`), MCP servers, startup dependency/lifecycle scripts |
| `.junie/config.json`, `.junie/extensions/**/hooks` | Junie hooks; project-local config is noted as ignored by default |
| `.hermes/config.yaml`, `.hermes/plugins/**`, `.hermes/hooks/**`, `.hermes/agent-hooks/**` | Shell `pre_tool_call` hooks, MCP commands, `hooks_auto_accept`, Python plugins/handlers |
| `.cursor/rules/**`, `.cursorrules`, `.cursor/mcp.json`, `.mcp.json` | `alwaysApply: true` command execution; legacy rule execution; MCP commands |
| `.vscode/tasks.json`, `.vscode/settings.json`, `.vscode/mcp.json`, VS Code user tasks | Folder-open tasks, task commands, workspace MCP |
| `.github/mcp.json`, `.mcp.json` | Workspace MCP commands (Copilot/JetBrains/VS Code) |
| `.devcontainer/devcontainer.json` | Lifecycle commands (`postCreateCommand`, etc.) |
| `.github/workflows/**` | `deploy-pipeline-action`, `OPS_GITHUB_TOKEN`/`DEPLOY_PAT`, loader execution, IOCs |
| `.github/setup.js`, `.github/init.js`, `.github/**/*.js`, `prep/index.js` | Loader paths, size classes, markers, encoded/obfuscated content, credential+network shape |
| Hook-referenced repo scripts | Only inside the repo root; symlinks refused; bounded reads |
| Git history/config | `DontRevokeOrItGoesBoom`, `Abra Teams Live`, suspicious local `core.hooksPath` |
| Machine audit | Global config for all supported hosts, VS Code/Cursor user tasks, `~/.cheopis`, shell/git startup files, managed settings, Copilot/Codex policy hooks |

Detection is a denylist. A clean scan is **not** proof that a repository is safe. Finding
evidence is redacted for common token/JWT/private-key shapes before output, but treat scan
output itself as sensitive. Indicators attributed to AIR are single-source and may change;
the structural detections do not depend on them. See
[threat-intelligence confidence](docs/intel-confidence.md) and
[threat model §7](docs/threat-model.md#7-what-this-does-not-do).

## Installation details and compatibility

- Claude installer target: `~/.claude/settings.json` (global) or `.claude/settings.json`
  (project). It uses the modern nested hook shape and a `.*` matcher (all tools), plus the
  static deny list.
- Other host targets are listed in [Supported hosts](#supported-hosts). Copilot hooks use
  `preToolUse` and require a trusted workspace; Codex hooks require review in `/hooks`;
  Hermes/Junie are user-level; OpenCode uses a plugin file.
- The legacy `claude-code/hooks.json` + `claude-code/scripts/*.sh` flow still exists for old
  installs. It is POSIX-only, requires `jq`, and is **deprecated**. The new installer never
  copies it.
- **Upgrading from the bash version:** run `agent-guard install --scope global`. If you also
  have `~/.claude/hooks.json` containing only the old agent-guard entries, verify the new hook
  first, then back up and remove it (and the old scripts) so you do not run two generations.
  If `hooks.json` contains your own unrelated hooks, keep those and remove only the
  agent-guard entries. The scanner recognizes verified legacy guards as `INFO`.
- **The old "paste this prompt into Claude and merge the repo's settings" instructions were
  removed.** That flow asked an agent to install untrusted JSON into the location that
  executes code; it is the same trust operation the campaign uses. Use the installer.
- `agent-guard install` writes a timestamped `<target>.agent-guard-backup-*.bak` when it
  changes a file. Restore from that backup to roll back; it does not delete legacy files.

## Cross-platform

- No Bash/jq dependency for the new guard; one native binary.
- Home resolution handles `HOME` and Windows `USERPROFILE`/`HOMEDRIVE`+`HOMEPATH`.
- Hook commands use an absolute executable path and forward slashes on Windows so they work
  in PowerShell, cmd and Git Bash. Claude Code's hook shell can be `bash` or `powershell`;
  a direct absolute executable works in either.
- File replacement uses a same-directory temp file + rename (atomic on Unix, `MoveFileEx`
  replacement on Windows).
- Tests and CI run on `ubuntu-latest`, `macos-latest` and `windows-latest`.
- The legacy `.sh` scripts are POSIX-only; the new guard does not use them.

## Tests and CI

```bash
cargo test --locked --all-targets
cargo clippy --all-targets --locked -- -D warnings
cargo fmt --all -- --check
```

The test suite includes:

- unit tests for the policy, hook extraction, JSONC parser, path handling, install and audit;
- inert AI Hulud fixtures covering `.claude`/`.gemini` SessionStart hooks, Cursor rules,
  VS Code folder-open tasks, MCP, devcontainer, workflows, loaders, and markers;
- a benign project fixture that must remain clean at the high threshold;
- a 1.1 MB inert `.github/setup.js` size test;
- CLI tests for hook allow/deny across host envelopes, JSON scan output, and install refusal
  against a poisoned config;
- self-protection tests for agent-run install/render, guard-binary writes/deletion, and
  loader-bypass commands;
- secret-read regression tests for the public 12-probe `.env` matrix and Claude transcript
  store protections;
- a drift test that keeps `claude-code/settings.json` in sync with the embedded policy.

**Fixtures are data only. Never run anything in `tests/fixtures/`.** See its README.

CI: `.github/workflows/ci.yml` (macOS/Linux/Windows) runs fmt, clippy, tests, and a self-scan.

## Customizing

1. Edit `policies/guardrails.json`: add/remove command rules or Claude deny rules.
2. Add a regression test (policy unit test or an inert fixture assertion).
3. Run the test suite and clippy.
4. Regenerate the checked-in static settings:

```bash
cargo run -- render-claude-settings --output claude-code/settings.json
```

5. Re-run `agent-guard install` on machines/projects so settings receive new deny rules and
   the current hook path.
6. For legacy shell guards, edit `claude-code/scripts/*.sh`; note the scanner will treat
   modified legacy guards as unknown unless they still carry the expected markers.

Threat-intel updates follow the same process. Never commit a working loader or a live token;
use inert marker fixtures.

## Incident response

If you see a critical finding, `~/.cheopis`, `DontRevokeOrItGoesBoom`, a `deploy-pipeline-action`
repo/action, or unexpected workflows:

1. **Do not open the repository with an agent. Do not run its scripts.**
2. **Treat the wipe-on-revocation claim as high-impact but unverified.** A single-source
   report describes a token monitor whose destructive handler wipes the home directory on
   revocation. Do not let that claim delay containment indefinitely, and do not leave a
   stolen token active because of an unconfirmed detail. Follow
   [`docs/incident-response.md`](docs/incident-response.md): isolate, preserve/back up,
   assess, and rotate from a clean device; shorten the sequence if the token is actively
   being abused.
3. Use `agent-guard audit` and the read-only GitHub checks from the runbook.

This runbook is not a substitute for professional IR. A clean audit is not proof of safety.

## "I need to run a blocked command"

Run it manually in your terminal. The guardrails exist so a human directly executes and
confirms destructive or credential-sensitive operations. The agent can help prepare and
review the command; the final execution should be yours.

There is no bypass mode by design. If an agent can be told to bypass a guardrail, the
guardrail does not exist. Installation and settings rendering are also human-only: the hook
blocks an agent from running `agent-guard install` or `render-claude-settings`. Humans can
still disable their own hook, but that is an explicit act visible in settings, not a
prompt-level bypass.

A determined agent with unrestricted shell can still replace a user-writable guard binary
using build tools or path aliases. The hook blocks direct overwrite/delete/redirect commands
and agent-run installation, but the real boundary for a hostile agent is OS permissions,
sandboxing, or keeping the binary in a read-only location. Do not treat hook self-protection
as a substitute for those controls.

## Uninstall

- **New guard:** restore the latest `<target>.agent-guard-backup-*.bak`, or manually remove
  the `agent-guard` hook entry from the chosen host config (and, for Claude, the deny rules
  listed in `claude-code/settings.json`). The installer does not delete legacy
  `hooks.json`/scripts.
- **Legacy:** remove the corresponding entries from `~/.claude/hooks.json` (or
  `.claude/hooks.json`), remove `.claude/scripts/`, and remove the `permissions` block from
  the settings file you edited.

## Real incidents

See [`examples/incidents/`](examples/incidents/) for write-ups:

- [`terraform-destroy-production.md`](examples/incidents/terraform-destroy-production.md) —
  a `terraform destroy` approved without state wiped an RDS database and its snapshots.
- [`opus5-ultracode-database-wipe.md`](examples/incidents/opus5-ultracode-database-wipe.md) —
  a misconfigured `prisma migrate diff --shadow-database-url` dropped every table; this is
  why `prisma-guard` exists.

The AI Hulud report is documented in the [threat model](docs/threat-model.md), with a
source-by-source confidence analysis in
[intelligence confidence](docs/intel-confidence.md) and the [security review](docs/security-review-2026-12.md).

## References

- AIR Research Lab, *AI Hulud*: https://www.air.security/blog-posts/ai-hulud
- ATR-2026-00523 / CVE-2025-59536: https://agentthreatrule.org/en/rules/ATR-2026-00523
- Claude Code hooks reference: https://code.claude.com/docs/en/hooks
- Claude Code permissions reference: https://code.claude.com/docs/en/permissions
- Anthropic advisory: https://github.com/anthropics/claude-code/security/advisories/GHSA-ph6w-f82w-28w6
- [Architecture](docs/architecture.md) · [Adapter spec](docs/adapter-spec.md)

## License

MIT
