# Security review — December 2026 (AI Hulud)

**Date:** 2026-12-15
**Scope:** `agent-guardrails` repository (README, install flow, `claude-code/` hooks and
scripts, policies, adapter spec) plus a read-only scan of the maintainer workstation's
known agent-config locations.
**Trigger:** AIR Research Lab's 10 December 2026 AI Hulud report and the Hermes findings
attached to the maintainer request, with a later challenge to the report's unverified scale
and attribution.
**Status:** Fixes implemented on this branch; verification below.

## 1. Method and safety

- Read all repository files: README, `claude-code/settings.json`, `claude-code/hooks.json`,
  six guard scripts, `policies/*.md`, `docs/adapter-spec.md`.
- Reviewed the public AI Hulud report, the ATR-2026-00523 rule (CVE-2025-59536), Claude Code
  hook/permission documentation, and the incident summaries.
- Did **not** independently measure the repository count, verify attribution, contact vendors,
  or reproduce the loader. The mechanism is treated as established; campaign specifics are
  treated as single-source. See [intelligence confidence](intel-confidence.md).
- Built synthetic, **inert** fixtures that mimic the campaign's file layout and marker strings.
  No fixture contains a working loader, credential-theft code, destructive handler, or real
  secret.
- Tested detection by reading file bytes and invoking our own hook adapter with JSON test
  inputs. **No fixture, cloned repository, or untrusted script was executed.**
- Ran the local machine audit against known global config/IOC paths. It did not execute
  repository content, use the GitHub token, or modify personal settings.
- Verified with `cargo test` (unit + integration), clippy, fmt, CLI exercises, fixture scans,
  and a self-scan.

The loader was not downloaded, executed, or analyzed dynamically. Findings about its behavior
are based on the cited public reporting, not on our own malware execution.

## 2. Findings

| ID | Severity | Finding | Status |
|---|---|---|---|
| F-01 | Critical | `PreToolUse`-on-Bash design cannot observe `SessionStart`/folder-open execution. The reported AI Hulud path runs before any agent tool call. | Fixed in architecture: pre-open scanner, install gate, host-patch guidance; documented limitation |
| F-02 | Critical | README/install flow tells an agent to read untrusted `settings.json`/`hooks.json`/scripts and merge them into `~/.claude/settings.json`. This is the attack's trust operation. | Removed from recommended flow; `agent-guard install` replaced it |
| F-03 | High | No credential-read guard. An agent could read `~/.ssh`, `~/.aws`, `~/.claude.json`, `.env` via `Read` or Bash. | Fixed: hook read guard + Bash rules + static `Read` denies |
| F-04 | High | No agent config-write guard. An injected agent could add hooks/rules/tasks/MCP servers itself. | Fixed: hook write guard + shell write rules + static `Edit` denies |
| F-05 | High | No coverage of `.cursor/rules/**`, `.gemini/settings.json`, `.vscode/tasks.json`, `.mcp.json`, devcontainers, workflows, `.github` loaders, or loader sizes/markers. | Fixed: scanner + `audit`; fixtures/regression tests |
| F-06 | High | No incident detection or safe response guidance for the proposed wipe marker/token-revocation trap. | Fixed: `agent-guard audit`, [incident runbook](incident-response.md), IOC table; guidance now marks the wiper claim as unverified |
| F-07 | Medium | Bash + jq scripts, duplicated policy, no Windows support, no tests, no CI. | Fixed: one Rust binary, two runtime deps, cross-platform tests/CI; legacy scripts kept for compatibility |
| F-08 | Medium | Policy/static deny lists could drift. | Fixed: single `policies/guardrails.json`, embedded at build time, drift test for `claude-code/settings.json` |
| F-09 | Medium | Hook paths depended on repository-local scripts and `PATH`; a repo could shadow the guard binary. | Fixed: installer writes an absolute executable path; scanner recognizes only verified legacy scripts |
| F-10 | Medium | No protection against hook/config symlink and path-escape tricks. | Fixed: scanner/install refuse symlinked or out-of-root config; hook canonicalizes paths for credential checks |
| F-11 | Medium | Hook adapters had no fail-closed behavior for malformed/oversized input or internal panics. | Fixed: malformed/empty/>2 MB hook input and panics are denied |
| F-12 | Medium | `skipDangerousModePermissionPrompt` (and, on the checked machine, `dangerouslySkipPermissions`) removes the extra permission safeguard. | Flagged by `audit`; **not changed automatically** on the maintainer machine; see §4 |
| F-13 | Medium | Campaign counts, attribution, specific IOCs and the wipe-on-revocation behavior were presented too confidently; some operational guidance depended on the unverified wiper claim. | Fixed: [intelligence confidence](intel-confidence.md), qualified messages, risk-balanced response runbook; structural detection decoupled from IOCs |

## 3. Detailed analysis

### F-01: the structural blind spot

The old model is "agent proposes command → PreToolUse → allow/deny". The reported AI Hulud
execution path is "folder opens → host reads repo config → SessionStart/folder-open hook →
loader". The
agent's tool-decision layer is never reached. Adding more Bash patterns cannot fix this.

The fix is architectural, not a bigger regex:

1. Scan before the repository is opened/trusted (`agent-guard scan`). This is the only
   control that runs before the host parses the config.
2. Refuse to install/merge a config with critical findings (`agent-guard install`).
3. Treat repository config as executable and review it like a build script.
4. Keep the host patched. CVE-2025-59536 was a pre-trust execution bug; the patched host
   added an enhanced trust warning, but patched hosts still load and execute repo hooks once
   trusted.
5. For untrusted repos, use a disposable container/VM with no production credentials.

We explicitly document that `PreToolUse` cannot stop `SessionStart`; we do not claim otherwise.
The scanner is a denylist and cannot prove a repository is safe.

### F-02: the install flow was itself a trust escalation

The README instructed users to paste a prompt telling Claude to read settings/hooks/scripts
from a repository and merge them into `~/.claude/settings.json`. An attacker who can commit
to the repository (the AI Hulud actor) can place a malicious hook in that config. The
instruction then asks the agent to install it into the executable location. Even without a
malicious hook, it trains the user to treat repository JSON as trusted merge input.

Replaced with `agent-guard install`:

- source of the installed rules is the binary's embedded policy, not the repo;
- the target is validated first; critical findings abort;
- only the guard's own hook is added; other hooks are preserved;
- existing permissions/keys are preserved; deny rules are deduplicated;
- backup + atomic write; dry-run; no symlink writes;
- the hook command is an absolute path to the trusted binary.

The old manual `cp` instructions remain as a legacy compatibility note only, with warnings.

### F-03/F-04: credentials and guardrail tampering

The new hook handles three tool classes beyond shell:

- **Read-like** (`Read`, `Grep`, `Glob`, and equivalents): path expansion, `$HOME` handling,
  canonicalization, and a deny list covering `.ssh`, `.aws`, `.kube`, `.gnupg`, `.azure`,
  GCP/gh config, keychains, `.docker/config.json`, `.npmrc`, `.netrc`, `.git-credentials`,
  `.claude.json`, `.terraform.d`, `.vault-token`, `.env*` (templates excluded), and browser
  credential files.
- **Write-like** (`Write`, `Edit`, `MultiEdit`, `NotebookEdit`, `apply_patch`, equivalents):
  deny writes to `.claude` settings/hooks, `.gemini/settings.json`, `.cursor/rules/**`,
  `.cursorrules`, `.vscode/tasks.json`, `.cursor/mcp.json`, `.mcp.json`, `.codex` hooks/config,
  `.devcontainer` is scanned but not write-denied, `.github/setup.js`/`init.js` and JS directly
  under `.github`. Workflow writes are content-screened for the campaign indicators.
- **Shell** (`Bash`, equivalents): the unified policy, including credential-read commands,
  download/pipe-exec, encoded payloads, git-hook pivots, and shell-based config writes.

Static Claude rules mirror the high-value paths as defense in depth. The hook does not rely
on the static layer because permission-rule implementations have had cwd/symlink edge cases
and do not exist in all hosts.

Finding evidence is whitespace-collapsed, bounded, and passed through a redactor for common
credential shapes (bearer tokens, GitHub/npm/Slack/API keys, AWS key IDs, JWTs, private-key
blocks, URL userinfo and `token=...`-style assignments) before it can reach terminal logs, CI
output or a ticket. Scanner output is still evidence, not a guarantee of redaction for every
unknown secret format.

### F-05: configuration surface coverage

The scanner now covers the full AI Hulud layout plus adjacent executable-config classes:
`.claude/settings.json`, `.claude/settings.local.json`, `.claude/hooks.json`,
`.gemini/settings.json`, `.cursor/rules/**`, `.cursorrules`, `.cursor/mcp.json`,
`.vscode/tasks.json`, `.vscode/settings.json` (key checks), `.mcp.json`,
`.codex/config.toml`/`hooks.json`, `.devcontainer/devcontainer.json`,
`.github/workflows/**`, `.github/**/*.js`, `.github/setup.js`, `.github/init.js`,
`prep/index.js`, and any repo-relative script referenced by a hook. It detects:

- SessionStart hooks that execute code, especially pre-trust `startup` matchers;
- `.github` scripts, download-and-exec, base64/hex/encoded PowerShell, inline interpreter code;
- credential access and credential+network in hooks/scripts;
- Cursor `alwaysApply` command execution; legacy `.cursorrules` execution;
- folder-open tasks and other suspicious VS Code tasks;
- project MCP server commands and devcontainer lifecycle commands;
- workflow `deploy-pipeline-action`, `OPS_GITHUB_TOKEN`/`DEPLOY_PAT`, and loader execution;
- loader size classes (reported 6.9–7.5 MB) and marker strings;
- git history marker `DontRevokeOrItGoesBoom`, `Abra Teams Live`, and suspicious local
  `core.hooksPath`;
- long encoded blobs and executable helper/statusLine/auto-approval settings;
- symlinked/out-of-root config and unparseable config.

### F-07: portability and testability

The old scripts need `bash`, `jq`, `grep` and POSIX. Windows was not supported. Policy was
copied into six scripts and could drift. There were no tests.

The Rust binary uses only `serde_json` and `regex` at runtime, embeds the policy, and is
tested with a fixture layout and CLI adapters. CI runs on Linux, macOS and Windows. The
legacy scripts remain for existing users; the installer does not copy them.

### F-13: intelligence confidence and operational overclaiming

The mechanism (repo config executing before tool calls) is documented behavior and an
independently known vulnerability class. The campaign's scale, attribution, specific IOCs and
the wipe-on-revocation behavior are primarily AIR-reported; secondary articles reviewed
mostly restate AIR or explicitly frame the count as AIR's observed campaign. The report's
wiper claim is attributed by AIR to earlier reporting, so it is second-hand. Absence of a
vendor advisory and zero VirusTotal detections at publication are not proof of falsity, but
they are also not independent confirmation.

We therefore:

- added [intelligence confidence](intel-confidence.md) with a claim-by-claim table;
- changed messages from "known AI Hulud indicator" to "reported AI Hulud indicator";
- revised the incident runbook so the unverified wiper claim does not cause indefinite delay
  in containment/rotation, while still avoiding an impulsive revocation from an infected host;
- keep structural detections (session-start/folder-open execution, config writes, credential
  reads) independent of campaign-specific IOCs.

If the wiper claim is retracted, only the incident-response ordering needs simplification. If
specific IOCs are retracted, remove them; the structural checks remain.

## 4. Local machine check (read-only)

Command run: `agent-guard audit --fail-on high` on 2026-12-15.

Result:

- **No critical findings. No `~/.cheopis` staging directory was reported. No global hook
  executed a loader.**
- Two **high** settings findings in `~/.claude/settings.json`:
  `dangerouslySkipPermissions: true` and `skipDangerousModePermissionPrompt: true`. These
  suppress permission-prompt friction and should be removed unless there is a deliberate,
  documented reason. They were **not** changed by this review; changing personal settings is
  a user decision.
- Five **info** findings for the existing legacy `~/.claude/hooks.json` guards, which were
  recognized as the old agent-guardrails shell scripts. Installing the Rust hook does not
  delete them. After verifying the new hook, remove the legacy `hooks.json`/scripts to avoid
  running two generations of guardrails.
- `~/.codex/config.toml` is scanned as text; a parse-error finding from an earlier development
  build was fixed (it was being treated as JSON). Current output has no TOML parse error.
- With the expanded host audit, two legitimate Hermes plugin test files were initially flagged
  Critical because they contained the phrase "local state" (matched as a browser credential
  file name) alongside network APIs. The detector was tightened to high-signal credential
  paths; the re-run is clean. This is a useful reminder that plugin source heuristics need
  precision, especially for user-installed OAuth/integration plugins.

The audit is intentionally scoped to known config/IOC paths. **A clean audit is not proof of
compromise or of safety.** The GitHub-side check must be done from a clean device; the
runbook explains why the tool does not use the potentially compromised token.

## 5. Verification

Run from the repository root:

```bash
cargo test --locked --all-targets
cargo clippy --all-targets --locked -- -D warnings
cargo fmt --all -- --check

# Detection against the inert campaign fixture
cargo run --quiet -- scan tests/fixtures/ai-hulud-repo --no-history --fail-on high

# Benign fixture must be clean at high threshold
cargo run --quiet -- scan tests/fixtures/benign-project --no-history --fail-on high

# Hook contract
echo '{"tool_name":"Bash","tool_input":{"command":"node .github/setup.js"}}' \
  | cargo run --quiet -- hook --host claude   # exit 2
echo '{"tool_name":"Bash","tool_input":{"command":"git status"}}' \
  | cargo run --quiet -- hook --host claude   # exit 0
echo '{"tool_name":"Write","tool_input":{"file_path":".claude/settings.json","content":"{}"}}' \
  | cargo run --quiet -- hook --host claude   # exit 2

# Local machine audit (read-only)
cargo run --quiet -- audit --fail-on high
```

Latest verification on the review host (macOS, Rust 1.94.0, 2026-12-30):

- 76 unit tests + 14 AI Hulud integration tests + 3 config-sync tests pass.
- The synthetic AI Hulud fixture produces 11 critical findings, including the `.claude` and
  `.gemini` SessionStart hooks, Cursor alwaysApply rule, VS Code folder-open task, MCP command,
  devcontainer command, workflow IOC, and inert loader markers.
- The benign project produces no high/critical findings; its legacy guard is recognized as
  info.
- The 1.1 MB inert `.github/setup.js` test triggers the critical large-loader rule.
- `install` refuses the poisoned fixture and leaves it byte-identical.
- Current local audit: 0 critical, 0 high, 1 medium (`~/.config/opencode/package.json`
  startup dependency install), 0 info, 118 files scanned. The earlier review run saw two
  high Claude permission settings and five info legacy-hook findings; those no longer
  appear. The tool did not change them.


## 5.1 Broad host coverage addendum (same day)

After the initial review, the scope was extended per the maintainer request to protect
OpenCode, Hermes, Claude, Codex, Copilot CLI, and IDE-hosted agents.

Implemented:

- **Host adapters:** Claude Code, Codex, Gemini, Copilot (CLI/VS Code/JetBrains), OpenCode,
  Hermes and Junie. All command hooks deny with exit 2; the OpenCode plugin throws on any
  non-zero result. Unknown shell-like tool names are policed, and Copilot `toolArgs` plus
  camelCase `filePath` are understood.
- **Installers:** per-host target selection and format-specific merge. Claude gets the static
  deny list; Codex/Gemini/Copilot/Junie get native hook entries; OpenCode gets a generated
  V2 plugin (V1 optional); Hermes gets a conservative YAML `pre_tool_call` hook with
  `fail_closed: true`. Hermes/Junie project-scope installs are rejected rather than silently
  ineffective.
- **Scanner coverage:** `.github/hooks/**`, `.github/copilot/settings*.json`,
  `.github/agents/**`, `.github/copilot-instructions.md`, `.github/instructions/**`,
  `.github/mcp.json`, `.vscode/mcp.json`, `opencode.json(c)`, `.opencode/plugins/**`,
  `.opencode/package.json`, `.junie/config.json`, `.junie/extensions/**/hooks/hooks.json`,
  `.hermes/config.yaml`, `.hermes/plugins/**`, `.hermes/hooks/**`, `.hermes/agent-hooks/**`,
  and Codex `config.toml` inline hooks.
- **Evasion checks:** Copilot `disableAllHooks`, Codex `[features] hooks = false`, OpenCode
  plugin disabling (`-agent-guard`), Hermes `hooks_auto_accept`, and project-local
  Junie/Hermes configs that the hosts ignore by default.
- **False-positive controls:** legitimate Copilot hook scripts under `.github/hooks/` are no
  longer labeled the AI Hulud loader unless they are startup hooks, loader paths, or show
  loader behavior. Plugin credential heuristics now use high-signal credential paths rather
  than generic words like "keychain", "credential" or "local state". The expanded audit
  initially produced two false Critical findings on Hermes plugin tests and was corrected.
- **IDE routing:** VS Code agent mode uses the Copilot, Claude or Codex harness; install the
  corresponding host. JetBrains Copilot supports Copilot CLI/Codex/Claude providers; Junie
  CLI has its own user hooks. Cursor remains scan-only because no pre-tool hook contract was
  found. Hook enforcement is a property of the harness, not the IDE.

Remaining verification gaps:

- The new hosts' installers and exact hook payloads still need validation against real
  runtimes on Windows, macOS and Linux; protocol-level tests and generated-config tests are
  in place.
- Codex hooks require host trust review; Copilot repository hooks require a trusted
  workspace. Codex/Copilot timeouts are host-managed; the guard keeps its hook fast.
- OpenCode V1/V2 plugin APIs differ; V2 is the default. JetBrains Junie IDE hook parity with
  Junie CLI was not independently verified.
- Hermes YAML and Codex TOML are parsed with conservative, documented heuristics and flag
  ambiguous block/flow forms for manual review.


## 5.2 Final self-protection hardening (same day)

A final gap review found three self-disable paths that were not covered:

- An agent with Bash could invoke `agent-guard install` itself, including `--exe` to point
  the host hook at a different executable.
- An agent could delete or chmod the agent config directory (for example `rm -rf ~/.claude`)
  even though it could not write the individual settings file.
- The guard executable itself was not protected; an agent could overwrite, delete or redirect
  over the running binary, and could bypass the `.github/setup.js` rule with
  `cd .github && node setup.js` or direct execution.

Implemented:

- Agent-run `agent-guard install` and `render-claude-settings` are blocked. The installer's
  `--exe` override is blocked for installer invocations and for `cargo run -- install`.
- Write/Edit tools cannot target the running guard executable. Shell commands that
  overwrite, delete, chmod, truncate, link or redirect over the current executable or its
  parent directory are denied. The current executable is resolved at runtime, so a renamed
  binary is still protected from direct writes.
- Shell rules block deletion/chmod/mutation of agent config directories and files, direct
  execution of `.github` scripts, `cd .github` followed by an interpreter, and
  `curl`/`wget -o` followed by an interpreter. Matching static Claude deny entries were
  added.
- The guard now states plainly that this is best-effort: a determined agent with unrestricted
  shell can still use build tools or path aliases to replace a user-writable binary. Use OS
  permissions, sandboxing, or a read-only install location for the real boundary.
- Ten command rules that used bounded gaps (`{0,200}`/`{0,500}`/`{0,80}`) were made
  gap-unbounded. A command padded with 300 spaces can no longer slip past credential-read,
  config-write/delete, or `.github` loader rules; regression tests cover the padding case.
- Bare `render-claude-settings` is blocked even through `cargo run`, because it can rewrite
  settings with deny-only content and remove the hook.

Verification increased to 73 unit + 14 AI Hulud integration + 3 config-sync tests. The
loader-bypass and self-protection commands are covered by policy and guard tests. Windows CI
caught quoted-path tokenization in the self-protection check; a regression test now covers
Windows paths with backslashes inside double quotes.


## 5.3 Claude Code workspace-secret and transcript exposure (2026-12-30)

A separate data-exposure issue was reviewed; it is documented in
[claude-code-data-exposure.md](claude-code-data-exposure.md). It is not an AI Hulud payload.
Claude Code can read workspace `.env`/`.npmrc`/private-key files through normal tool calls,
send the contents to the model, and retain plaintext transcripts/file history.

- The independent [agent-secrets 12-probe matrix](https://github.com/fullstack-school/agent-secrets)
  (Claude Code 2.1.337, 7 December 2026) reported 4 unprompted reads in default mode; with
  `Read(./.env)` deny rules, 9 of 12 still leaked. With a PreToolUse hook that matches only
  the literal `.env`, 5 of 12 still leaked. Only the sandbox plus deny rules reached 0 of 12,
  and `failIfUnavailable` matters when bubblewrap/Seatbelt is unavailable.
- Direct simulation of all 12 probes against the current `agent-guard` hook blocks 10 of 12.
  The remaining two are `grep -r` and `npm test`, which open the secret without naming it.
  Those require the host sandbox; the hook is not a filesystem boundary.
- New command rules cover bare/relative `.env`, `.npmrc`, `.netrc`, `.git-credentials` and
  private-key names, `cp`/`source`, command substitution, shell-glob variants such as `.en?`,
  and secret-looking `printenv` variables. Claude transcript/file-history stores are also
  read-blocked.
- Static Claude deny entries were expanded for project-level private-key/npm files and
  `~/.claude/projects` / `~/.claude/file-history`. The audit reports those stores
  (`privacy.claude-transcript-store`, Medium) and an explicit long `cleanupPeriodDays`
  (`settings.cleanup-period`, Medium). It does not delete them.
- Host telemetry and hidden background requests (Datadog/Anthropic event endpoints and the
  claimed hidden suggestion calls) are host behavior, not tool calls. They are not blocked
  by this hook, and the exact traffic is version-sensitive. `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`
  reduces some traffic but does not stop the workspace-read path.
- Recommended: keep live secrets out of the workspace, use the sandbox with
  `allowUnsandboxedCommands: false` and `failIfUnavailable: true`, set a short retention
  window or `--no-session-persistence`, rotate secrets that a session may have read, and
  rerun the matrix after host upgrades.

Verification: 76 unit + 14 AI Hulud integration + 3 config-sync tests. The audit now
includes the transcript/retention checks; no transcript store was present on the current
host run.

## 6. Residual risk and accepted trade-offs

- **Scanner denylist:** a novel pre-trust execution shape can evade detection. The pre-open
  gate is a risk-reduction control, not a proof.
- **Self-protection is best-effort:** direct binary tampering and agent-run installation are
  blocked, but an unrestricted shell can still rebuild or replace a user-writable binary.
  Do not rely on the hook as an OS sandbox; use file permissions, sandboxing or a read-only
  install location.
- **Host differences:** Claude/Codex/Gemini/Copilot/OpenCode/Hermes/Junie/Cursor have
  different hook/trust/timeout semantics. Scanner coverage is broader than hook enforcement.
  Codex/Copilot require trust review and have host-managed timeouts; OpenCode has V1/V2 API
  drift; Hermes/Junie installs are user-level. IDE hook enforcement depends on the harness,
  not the IDE.
- **Policy is a command-string filter:** obfuscated commands, an interpreter loading code from
  the network, or a brand-new unknown loader can bypass regexes. Fail-closed applies to the
  adapter's input handling, not to arbitrary program behavior after a command is allowed.
- **No runtime process/network monitoring:** an already executed loader is outside the
  tool's enforcement. Use OS isolation and network egress controls for high-value assets.
- **Host data flow is outside the hook:** `grep -r`, `npm test`, host telemetry, hidden
  background requests and host-written transcripts are not controlled by PreToolUse. The
  current hook blocks 10 of the 12 public secret-read probes; the sandbox and retention
  settings are required for the rest.
- **Personal settings not changed:** the tool reports rather than silently editing user
  preferences. The two dangerous Claude permission keys flagged in the original review no
  longer appear in the current audit; the tool did not remove them.
- **No live malware testing:** the campaign's actual loader was not executed. Detection of
  the size class, file layout and markers is based on public reporting and inert fixtures.
- **Git history scanning is bounded** (20 matches per marker) and requires `git`. An attacker
  can rewrite history; the absence of a marker is weak evidence.
- **IOC freshness:** the embedded indicators are from the December 2026 reporting and are
  single-source. Future variants require reviewed updates. A positive IOC-only finding can be
  a legitimate name/documentation match and is not proof of compromise.
- **Intelligence uncertainty:** the campaign's counts, attribution and wiper behavior are not
  independently verified. Controls are justified by the mechanism; they do not depend on the
  campaign's scale being correct.

## 7. Maintainer action items

1. Remove `dangerouslySkipPermissions` and `skipDangerousModePermissionPrompt` from personal
   Claude settings unless an explicit, documented exception exists.
2. Install the Rust guard with `agent-guard install --scope global`; verify with the hook
   commands above; then retire the legacy `~/.claude/hooks.json` and `~/.claude/scripts`.
3. Keep Claude Code/Codex/Gemini/Copilot/OpenCode/Hermes/Junie/Cursor/VS Code patched. Do
   not trust cloned repositories automatically.
4. Run `agent-guard scan <repo>` before opening a new repository, and in CI/pre-commit where
   possible.
5. Treat any positive `~/.cheopis` or `DontRevokeOrItGoesBoom` hit as an incident:
   follow [incident-response.md](incident-response.md). Treat the reported wiper as
   high-impact but unverified; do not let it keep a stolen token active indefinitely.
6. Install hooks for every agent host you actually use (`--host codex`, `gemini`, `copilot`,
   `opencode`, `hermes`, `junie` as applicable); scanning alone does not enforce tool-level
   policy. Verify trust-review steps in each host after install.
7. Keep the installer and guard binary in a location the agent cannot write when possible,
   and use OS sandboxing/permissions as the boundary for hostile agents. Self-protection
   closes direct self-disable paths but is not an OS sandbox.
8. Enable Claude Code's sandbox in fail-closed mode, keep live secrets out of the workspace,
   set a short transcript retention window, and rotate any secret an agent session may have
   read. Re-run the 12-probe matrix after Claude Code upgrades.
6. When/if a loader-like payload is found, preserve evidence and engage IR rather than
   running cleanup commands from the repository.
