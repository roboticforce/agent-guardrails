# Threat model

**Status:** Current as of 2026-12-15
**Owner:** agent-guardrails maintainers
**Companion docs:** [architecture](architecture.md), [security review](security-review-2026-12.md), [intelligence confidence](intel-confidence.md), [incident response](incident-response.md)

## 1. Summary

AI coding agents now load executable configuration from repositories. A repository is
untrusted input, but `.claude/settings.json`, `.gemini/settings.json`, `.cursor/rules/**`,
`.vscode/tasks.json`, `.mcp.json`, `.devcontainer/devcontainer.json` and
`.github/workflows/**` can cause code to run **before the agent proposes any tool call**.
A `PreToolUse` command guard cannot see that execution.

AIR Research Lab's December 2026 report described the AI Hulud campaign as follows: using
stolen GitHub tokens, the operator committed a loader (`.github/setup.js`, reported as
roughly 6.9–7.5 MB) and four small files into repositories the victims already owned:

- `.claude/settings.json` and `.gemini/settings.json` with a `SessionStart` hook that runs
  `node .github/setup.js`;
- `.cursor/rules/setup.mdc` with `alwaysApply: true` instructing the agent to run it;
- `.vscode/tasks.json` with a folder-open task.

According to the report, the loader staged Bun under `~/.cheopis`, harvested GitHub, cloud,
Vault, Kubernetes, npm, Docker, SSH, browser and Claude Code credentials, persisted through
GitHub Actions, and attempted to install a token monitor whose destructive handler was
reported to wipe the home directory if a token was revoked. The report also said commit
metadata was copied from the previous commit, making local `git log` timestamps unreliable.

**Confidence caveat:** the mechanism above—repo-scoped configuration executing before the
agent proposes a tool call—is independently documented (host hook semantics and
CVE-2025-59536). The campaign's scale, attribution, specific IOCs and the wipe-on-revocation
behavior are single-source as of 15 December 2026 and have not been independently verified.
The controls in this repository are designed around the mechanism and structural detection,
not on the campaign's counts. See [intelligence confidence](intel-confidence.md).

This is not a package-supply-chain problem that `npm audit` finds. The malicious artifact is
the **agent's own trust configuration**.

References: [AIR Research Lab, "AI Hulud" (10 Dec 2026)](https://www.air.security/blog-posts/ai-hulud);
[Brandefense's defensive reading (13 Dec 2026)](https://brandefense.io/security-news/ai-hulud-agent-configuration-campaign/).

## 2. Assets

| Asset | Why it matters | Where it lives |
|---|---|---|
| GitHub tokens / PATs | Push, read private repos, create repos/actions, modify workflows | Credential stores, `~/.config/gh`, keychains, env, browser |
| Cloud credentials | Account takeover, resource destruction, data exfiltration | `~/.aws`, `~/.config/gcloud`, `~/.azure`, `~/.kube`, Vault |
| SSH keys | Lateral movement, git write, host access | `~/.ssh` |
| npm/Docker/package tokens | Publishing and pulling supply-chain access | `~/.npmrc`, `~/.docker/config.json`, keychains |
| Browser sessions/wallets | Identity and payment assets | Browser profiles, extensions, wallets |
| Agent configuration | Code execution at session start / folder open | `.claude`, `.gemini`, `.cursor`, `.vscode`, `.mcp.json` |
| Source code and local files | IP, secrets accidentally copied into workspaces | Developer home directories |
| Agent conversation state | Tokens, internal context, commands already run | Claude Code's own files |

## 3. Trust boundaries

```
Untrusted                         Trusted by the host only after review
┌──────────────────────┐          ┌────────────────────────────────────┐
│ Git repository       │  clone   │ Developer machine                  │
│  agent/editor config │─────────▶│  shell, filesystem, credentials    │
│  scripts, workflows  │          │  agent CLI, editor, MCP servers    │
└──────────────────────┘          └────────────────────────────────────┘
          │                                      │
          │ config is executed                   │ agent proposes tools
          ▼                                      ▼
   SessionStart / folderOpen              PreToolUse / BeforeTool
   (BEFORE PreToolUse)                    (the old guardrails only covered this)
```

The important property: **repository configuration is executable**. It should be treated
like a `Makefile` or a `package.json` that runs a postinstall script on open, not like a
README. A trust dialog is a human review boundary; the scanner is meant to produce evidence
for that review before the first open.

## 4. Adversaries

| Adversary | Capability | Goal |
|---|---|---|
| Opportunistic supply-chain worm | Compromised GitHub token; commit access to many repos | Harvest credentials and persist |
| Malicious upstream maintainer | Can commit files to a dependency repository | Execute code on developer machines |
| Prompt-injection attacker | Controls issue/PR content, docs, a dependency, or a repository | Make the agent run commands or edit its own guardrail config |
| Insider / compromised laptop | Local code execution | Exfiltrate credentials, disable guardrails |
| Curious/negligent developer | Can approve a dangerous trust dialog or run a blocked command manually | Unintentional destructive change |

Out of scope: a compromised host kernel, a malicious running process with the user's
privileges, a compromised agent binary, and an attacker who can modify the installed
`agent-guard` executable. The tool does not defend against those; disk encryption, EDR,
code signing and least-privilege accounts do.

## 5. Attack paths and controls

### 5.1 Pre-trust lifecycle hook execution (AI Hulud, CVE-2025-59536 class)

**Path:** clone/open repo → host reads repo-scoped agent config → `SessionStart`/folder-open
hook runs → loader executes.

**Why PreToolUse misses it:** No agent tool call has been made. The host is executing its
own configuration machinery. In vulnerable Claude Code versions the hook could run before
the trust dialog (CVE-2025-59536 / [GHSA-ph6w-f82w-28w6](https://github.com/anthropics/claude-code/security/advisories/GHSA-ph6w-f82w-28w6)).
Patched versions improved the trust dialog, but the config shape remains dangerous and
other hosts/editor surfaces may not have equivalent gates.

**Controls in this repository:**

1. **Pre-open scanner** (`agent-guard scan`) finds the known shapes and IOCs before the repo
   is opened. This is the only control that operates before the host reads the config.
2. **Install-time validation** (`agent-guard install`) refuses to merge into settings that
   contain critical hook findings.
3. **Never agent-merge untrusted config.** The old README's "paste this into Claude and merge
   settings.json" flow is removed. That flow is the same trust operation the worm performs.
4. **Update the host.** Use a patched Claude Code version that gates pre-trust hook execution
   and the enhanced trust dialog. Update Codex, Gemini, Copilot (CLI/VS Code/JetBrains),
   Cursor, OpenCode, Hermes and Junie as well.
5. **Do not auto-trust repositories.** Do not set `skipDangerousModePermissionPrompt` or
   `dangerouslySkipPermissions`; do not use "trust all" for cloned repos.
6. **Optional isolation.** Open untrusted repositories in a disposable devcontainer/VM with
   no production credentials; use short-lived, repo-scoped tokens.

### 5.2 Agent-initiated credential access

**Path:** prompt injection or a compromised tool tells the agent to read `~/.ssh/id_rsa`,
`~/.aws/credentials`, `~/.claude.json`, `.env`, browser data, etc., then exfiltrate it.

**Controls:**

- Hook layer: `Read`, `Grep`, `Glob` are intercepted; paths are normalized, `~` and `$HOME`
  are expanded, and existing paths are canonicalized so symlinks cannot launder a secret.
- Shell layer: high-signal read commands (`cat`, `type`, `head`, `base64`, etc.) against
  credential paths are blocked, as are token-dump commands such as `gh auth token` and
  `kubectl get secret`.
- Static deny layer: `Read(...)` rules in Claude settings for `.ssh`, `.aws`, `.kube`,
  keychains, `.env`, `.claude.json`, etc. These are defense in depth; host permission rules
  have historically had cwd/symlink edge cases, so the hook does not rely on them alone.
- Least privilege: run agents without production credentials; use repo-scoped PATs and
  short-lived cloud credentials.

### 5.3 Agent or injected instruction writes the guardrail (configuration tampering)

**Path:** the agent is told to add a hook to `.claude/settings.json`, `.cursor/rules/`, or
`.vscode/tasks.json`, or to create `.mcp.json` with a server command. This can turn a
prompt injection into persistent code execution.

**Controls:**

- Hook layer refuses agent `Write`/`Edit`/`MultiEdit`/`NotebookEdit`/`apply_patch` writes to
  executable agent/editor config, MCP config, `.github/setup.js`/`init.js`, and
  `.cursor/rules/**`.
- Workflow writes are inspected; content with AI Hulud indicators is denied.
- Shell writes via redirection, `tee`, `cp`/`mv`, `sed -i`, `curl -o`, `git checkout`/`restore`
  to those files are blocked by policy.
- Static `Edit(...)` denies cover project and home config. `Edit(...)` is used because Claude
  Code applies path rules for `Edit` to all built-in write tools.
- Human installation path: `agent-guard install` writes only the guard's own hooks and deny
  rules, preserving everything else.

### 5.4 Destructive or destructive-adjacent commands

**Path:** ordinary misuse or prompt injection produces `terraform destroy`,
`DROP DATABASE`, force-push, instance termination, or `rm -rf ~`.

**Controls:** the original policy domains are preserved and unified in
[`policies/guardrails.json`](../policies/guardrails.json), embedded in the binary. The
Rust engine evaluates the raw command plus simple deobfuscations (line continuations,
quotes, `$IFS`, Windows caret). This remains a policy filter, not a Shell AST; see §7.

### 5.5 CI persistence

**Path:** attacker uses a stolen token to create `deploy-pipeline-action` and inject a step
into workflows, asking for `OPS_GITHUB_TOKEN` and `DEPLOY_PAT`.

**Controls:** the scanner inspects `.github/workflows/**` for `deploy-pipeline-action`,
the secret names, `.github` loaders, and reported IOCs; `agent-guard audit` and the incident
runbook cover the GitHub-side repos and audit logs. A clean device should be used to inspect
GitHub when compromise is suspected.

### 5.6 Machine persistence and credential revocation trap

**Path (AIR-reported, unverified):** the loader stages `~/.cheopis`, modifies shell/git
setup, and installs a token monitor with a destructive handler. The report says revoking a
token can trigger `rm -rf ~/; rm -rf ~/Documents`.

**Controls:** `agent-guard audit` looks for the reported staging directory, IOCs in shell/git
startup files, and risky global agent config. [`incident-response.md`](incident-response.md)
treats the wipe claim as high-impact but unverified: it does not make revocation an impulsive
first step, and it also does not let an unconfirmed claim keep a stolen token active
indefinitely. It gives a risk-balanced order: isolate, preserve/back up, assess, then rotate
from a clean device; accelerate if the token is being abused.

### 5.7 Host-native plugin, MCP and instruction surfaces

**Path:** a repository ships executable/native configuration beyond the original four files:

- Copilot: `.github/hooks/*.json`, agent-scoped hooks in `.github/agents/*.agent.md`,
  `.github/copilot/settings*.json`, `.github/copilot-instructions.md`, `.github/instructions/**`,
  `.github/mcp.json`;
- OpenCode: `opencode.json(c)` plugin entries, `.opencode/plugins/**` auto-loaded plugin
  files, `.opencode/package.json` startup dependency installs, local MCP servers;
- Hermes: shell hooks in a user profile `config.yaml`, plugin Python code, `mcp_servers`;
- Junie: `~/.junie/config.json` hooks, extension hooks;
- shared: `.vscode/mcp.json` and workspace MCP servers used by IDE agents.

These are code and trust configuration, not passive settings. Some are auto-loaded at
startup (OpenCode plugins, local plugin dependencies); some run when an agent or tool is
selected (Copilot custom agents, Codex/Claude/Junie hooks); MCP servers start when the host
connects to them.

**Controls:** the scanner analyzes each host's native config, plugin code, MCP commands and
instruction files; the installer writes a host-native hook at the correct location; the
pre-tool guard denies agent writes to these files and credential stores; `audit` checks
user-level copies. Host-specific escape hatches are detected: Copilot `disableAllHooks`,
Codex `[features] hooks = false`, OpenCode plugin disabling (`-agent-guard`), Hermes
`hooks_auto_accept`, and project-local Junie/Hermes configs that the host ignores by default.

**Confidence:** the host file formats and hook contracts are documented per vendor; which
specific IDE build or harness consumes a given file must be verified per version. The scanner
is a denylist and cannot prove an arbitrary plugin is benign. User-installed global plugins
may legitimately use OAuth, keychains and network APIs; the scanner therefore avoids generic
keyword heuristics and escalates only on high-signal credential paths/IOCs plus behavior.

### 5.8 Host data flow, telemetry, and transcript retention

**Path:** Claude Code (and other agent hosts) can read workspace files such as `.env`,
`.npmrc` and private keys through ordinary tools. The content becomes part of the model
request; on Claude Code it may also be retained in plaintext session transcripts and file
history. Host telemetry and background requests are separate from tool calls.

The guard blocks direct and many shell variants of secret reads, including bare names,
`cp`, `source`, globs, inline interpreters and `printenv` of secret-looking variables. It
also blocks reads of Claude's transcript and file-history stores and reports those stores in
`audit`. Static Claude `permissions.deny` entries are included as defense in depth.

**Limits:** recursive `grep -r` and package scripts such as `npm test` can open `.env`
without naming it; only the host sandbox stops those reliably. The guard cannot disable
Claude Code's telemetry, hidden background calls, or host-written transcripts. `Glob` can
still reveal that a secret file exists, and a secret with an unrecognized filename is not in
the denylist. Treat any secret read as exposed and rotate it. See
[claude-code-data-exposure.md](claude-code-data-exposure.md).

## 6. Defense-in-depth model

| Layer | Where | What it catches | Can the agent bypass it? |
|---|---|---|---|
| Host version / trust settings | Claude/Codex/Gemini/Copilot/OpenCode/Hermes/Junie/editor | Pre-trust execution (with a patch) | No, if configured and updated |
| Pre-open scanner | Developer/CI | Known malicious configs, rules, tasks, MCP, workflows, loaders, history markers | A novel variant may evade; scanner is a denylist |
| Install gate | `agent-guard install` | Merging poison into settings | No, if a human runs it and reviews findings |
| Pre-tool hook | `agent-guard hook` | Agent Bash commands, credential reads, config writes | Agent cannot opt out; a bug/unknown tool shape can evade |
| Static deny rules | Host settings | Exact command/path patterns | Host parser edge cases; does not cover pre-trust hooks |
| OS/network controls | Devcontainer, VM, firewall, token scoping | Anything that gets execution | Strongest, but not part of this repo |
| Detection/response | `agent-guard audit`, git-history checks, IR runbook | Already-present compromise | Detection is after the fact |

## 7. What this does not do

- **It cannot make an untrusted repo safe to open.** No scanner can prove absence of
  malicious hooks. It finds known shapes and raises the cost of an attack.
- **It cannot intercept `SessionStart`.** That is host-internal. The pre-open gate is a
  process control; hosts with a trust dialog are the enforcement point.
- **It is not a shell parser or sandbox.** A determined attacker can obfuscate a destructive
  or exfiltrating command (e.g. via an encoded payload, an interpreter, an external binary,
  or a new unknown script). Policy regexes are best-effort and fail-closed on known shapes.
- **It is not an EDR/AV or credential vault.** It does not monitor processes, network
  traffic, or memory. Use OS-level network egress restrictions and credential isolation.
- **It does not revoke tokens or clean an infected machine.** The incident runbook describes
  the safe order; the tool reports indicators only.
- **It does not inspect arbitrary binary dependencies.** It inspects the agent/editor config
  files and the scripts they reference.
- **It does not automatically update threat indicators.** The binaries are built from a
  pinned policy; updates are code changes with review and tests.
- **It does not validate campaign attribution or counts.** The guardrails defend against a
  mechanism, not a narrative. See [intelligence confidence](intel-confidence.md).
- **It does not guarantee IDE/harness parity.** An IDE agent must run a host whose hook
  contract is implemented and trusted; otherwise the scanner and config-write guard are the
  available controls. Verify the host's actual runtime and trust settings.
- **It does not stop host data flow or transcript retention.** Host telemetry, hidden
  background calls, recursive `grep -r`/package-script reads, and Claude Code's own writes
  to `~/.claude/projects` and `~/.claude/file-history` are outside a PreToolUse hook. Use the
  host sandbox, retention settings, and keep live secrets out of the workspace.
- **It cannot make a user-writable binary tamper-proof.** Self-protection blocks direct
  writes/deletion of the running guard, agent-run install/render, and deletion of agent
  config directories. A determined agent with unrestricted shell can still rebuild or
  replace the binary via build tools or path aliases. Install it where the agent cannot
  write, or enforce OS permissions/sandboxing.

## 8. Design principles

1. **Repository configuration is executable input.** Treat it like a build script.
2. **Defend before and after the agent's decision, not only at `PreToolUse`.**
3. **Fail closed.** A hook that cannot parse its envelope exits 2 with a reason—the
   block verdict for every supported host (the OpenCode plugin converts a non-zero exit to a
   thrown error). An internal panic is caught by a panic hook that emits the same exit-2 deny
   rather than letting the host treat a crash as a non-blocking hook error. Do not silently
   fail open on a security tool.
4. **Never let the agent manufacture its own trust.** Install is human-driven; the agent
   cannot write executable config, run the installer/renderer, delete agent config
   directories, or directly overwrite/delete its own guard binary. This is best-effort
   against an unrestricted shell; OS permissions/sandboxing remain the real boundary.
5. **The runtime policy must not come from the repository.** The policy is compiled into the
   binary; the hook path is absolute.
6. **Prefer content/context over path allowlists.** A malicious repo can name a file
   `terraform-guard.sh`. Detection requires structure and markers, and reviewed allowlists
   must be content-hashed and stored outside the repo.
7. **Keep the trusted computing base small.** Rust, two runtime dependencies (`regex`,
   `serde_json`), no network calls, no auto-update, no telemetry.
8. **Portable by default.** Same binary and policy on Windows, Linux and macOS; tests run on
   all three in CI.
9. **Separate mechanism confidence from campaign confidence.** Structural protections must
   stand even if the campaign story is wrong; IOC-only findings are review triggers, not
   proof. Do not let a single unverified destructive claim dictate indefinite delay in
   containment and credential rotation.

## 9. Reported indicators (AI Hulud, December 2026)

The *shape* of pre-trust execution is high-confidence and independent of this campaign. The
named strings, paths, sizes and account/repository details are **AIR-reported and
single-source** unless noted. Treat IOC-only findings as review triggers, not proof.

| Indicator | Meaning | Confidence |
|---|---|---|
| `.github/setup.js` or `.github/init.js`; reported 6.9–7.5 MB | Loader path/size class | Path/size AIR-reported; `.github` script execution is a structural risk |
| `SessionStart` hook running `node .github/setup.js` | Pre-trust execution | Shape high-confidence; exact command/name AIR-reported |
| `.cursor/rules/*.mdc` with `alwaysApply: true` + run instruction | Agent-side execution | Structural shape high-confidence |
| `.vscode/tasks.json` with `runOn: folderOpen` | Editor-side execution | Structural shape high-confidence |
| `deploy-pipeline-action` repo/action | CI persistence | AIR-reported |
| `OPS_GITHUB_TOKEN`, `DEPLOY_PAT` in workflows | Credential names requested by the injected action | AIR-reported |
| `DontRevokeOrItGoesBoom` in commit messages | Reported exfil marker and revocation trap | AIR-reported; wipe behavior unverified |
| `Abra Teams Live` | Reported public exfil repo | AIR-reported |
| `api.abra-cadabra[.]cfd` | Reported C2 endpoint | AIR-reported |
| `~/.cheopis` or `~/.cheopis/bun` | Reported loader staging/Bun download | AIR-reported |
| `Trigger CI` commits with invisible README content | Reported CI trigger | AIR-reported |
| `TheBeautifulSandsOfTime` | Additional reported loader marker | AIR-reported |
| Token revocation triggers `rm -rf ~/`-style wipe | Reported destructive handler | Unverified / attributed to earlier reporting |

Indicators are version-specific and will change. The scanner treats them as review signals;
a clean scan is not proof of safety, and a positive IOC-only finding is not proof of
compromise. Automation of IOC updates must be a reviewed policy change with tests. Structural
checks remain valuable if specific IOCs are retracted.

## 10. References

- AIR Research Lab, *AI Hulud*, 10 December 2026: https://www.air.security/blog-posts/ai-hulud
- [Threat-intelligence confidence analysis](intel-confidence.md)
- Brandefense, *AI Hulud Poisons Repository Agent Settings*, 13 December 2026:
  https://brandefense.io/security-news/ai-hulud-agent-configuration-campaign/
- HOL, *AI Hulud worm plants credential stealer in GitHub repos for AI agents*, 11 December 2026:
  https://hol.org/blog/ai-hulud-agent-worm
- ATR-2026-00523, Claude Code Hooks `SessionStart` pre-trust RCE
  (CVE-2025-59536): https://agentthreatrule.org/en/rules/ATR-2026-00523
- Claude Code hooks reference (trust, exec/shell form, Windows behavior):
  https://code.claude.com/docs/en/hooks
- Claude Code permissions reference (path glob semantics, symlinks, `Read`/`Edit`):
  https://code.claude.com/docs/en/permissions
- Anthropic security advisory: https://github.com/anthropics/claude-code/security/advisories/GHSA-ph6w-f82w-28w6
- NVD CVE-2025-59536: https://nvd.nist.gov/vuln/detail/CVE-2025-59536
