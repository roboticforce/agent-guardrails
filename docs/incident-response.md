# AI Hulud incident response

**A destructive token-revocation handler is reported, but the claim is single-source and
unverified. This runbook does not tell you to delay containment indefinitely.**

AIR's report says a token monitor includes a destructive handler (`rm -rf ~/;
rm -rf ~/Documents`) and that revoking the stolen token while the monitor is active can
trigger the wipe. A careful secondary analysis notes that AIR attributes this behavior to
earlier reporting, so it is second-hand within the evidence chain. Treat it as a
**high-impact, unverified** risk signal—not as established fact. An active stolen token is
also harmful, so do not let an unconfirmed claim keep credentials alive indefinitely.

This runbook is defensive. It is not a substitute for professional incident response, legal
advice, or the policies of your organization. If this is a company machine, contact your
security team immediately.

## 0. Revocation decision under uncertainty

Use these branches with your IR contact; if you have no IR support, prefer the branch that
protects data and stops ongoing abuse without leaving the machine usable.

| Situation | Action |
|---|---|
| You can isolate and rebuild the machine, and data is backed up | Contain it, preserve evidence/backups, rebuild, then revoke/rotate from a clean device promptly. The reported wiper is then largely moot because the old host is gone. |
| The attacker is actively using the token right now | Prioritize stopping abuse: isolate the host from the network, preserve/back up what you can, and revoke/rotate from a clean device without waiting for a full forensic conclusion. Accept residual wiper risk; backups mitigate it. |
| You cannot rule out the wiper and cannot back up critical local data | Isolate the host, preserve it, and get IR help. Do not run cleanup scripts or repeatedly trigger revocation from the suspect host. Secure a backup as soon as practical, then coordinate rotation. |
| The machine is already isolated, data is protected, and you are waiting only on the unverified wiper claim | Do not wait indefinitely. Finish containment/backups and rotate. A stolen token left active is a known, ongoing risk; the wiper is an unverified one. |

This is a risk trade, not a proof. Record which branch you chose and why in the incident log.

This runbook's confidence labels and source notes are in
[intelligence confidence](intel-confidence.md).

## 0.1 Do not do these

- Do **not** run `.github/setup.js`, `node .github/setup.js`, any Cursor rule instruction, or
  any script from the suspect repository.
- Do **not** open the suspect repository in Claude Code, Cursor, VS Code, or another agent.
  Do not `git pull`, `git checkout`, `npm install`, or run build/test commands that execute
  repository lifecycle scripts.
- Do **not** revoke from the potentially infected host itself. Use a clean device.
- Do **not** make revocation an impulsive first step before isolating the host and securing a
  backup—but do **not** let the unverified wiper claim delay rotation indefinitely.
- Do **not** run "cleanup" commands copied from the repository or from an unknown chat.
- Do **not** paste credentials, token values, or full `settings.json` contents into tickets or
  chat. The tool's findings redact evidence.
- Do **not** restore `.claude`, `.gemini`, `.cursor`, `.vscode`, `.github` or shell config from
  a backup without reviewing it.

## 1. Contain, preserve, and secure data

1. **Stop using the machine for sensitive work.** If possible, disconnect it from the network
   (Wi-Fi/Ethernet) to stop exfiltration. Preserve the machine state; do not immediately wipe
   or reboot if you need volatile evidence and have IR support. If you are not doing formal
   forensics, prioritize containing the threat and protecting data.
2. **Get a clean device** (a different machine) for account and GitHub actions. Do not use the
   suspect machine to authenticate to GitHub, cloud, npm, or password managers.
3. **Back up important local data** to encrypted offline media before destructive remediation.
   The reported revoke-triggered wipe is one reason this backup is protective, but a backup
   is good incident practice regardless. Copy user data; do not copy/restore executable agent
   config, browser profiles, or binaries from the suspect machine into the clean
   environment.
4. **Record the timeline** (who opened which repo, when). Preserve logs and git repositories
   for review. Do not clean git history before evidence capture.

## 2. Triage the machine

On the suspect machine, prefer read-only checks that do not execute repository content:

```bash
agent-guard audit --fail-on high
agent-guard scan /path/to/suspect-repo --no-history --fail-on high
```

`agent-guard audit` checks:

- `~/.cheopis` and platform variants (loader staging; Bun download);
- global Claude/Codex/Gemini/Copilot/OpenCode/Hermes/Junie config plus Cursor/VS Code
  tasks for pre-trust hooks, plugins and MCP commands;
- shell and git startup files for the IOCs;
- `~/.gitconfig`/git config for `core.hooksPath` pivots.

Manual cross-checks:

```bash
# AI Hulud loader/staging/provenance markers
ls -la ~/.cheopis 2>/dev/null
# A downloaded Bun would be here: ~/.cheopis/bun
find . -maxdepth 3 -path '*/.github/setup.js' -o -path '*/.github/init.js' 2>/dev/null
du -h .github/setup.js 2>/dev/null     # reported loader: 6.9–7.5 MB

# Commit message markers (read-only)
git log --all --grep='DontRevokeOrItGoesBoom' --oneline -n 20
git log --all --grep='Abra Teams Live' --oneline -n 20
git log --all --grep='Trigger CI' --oneline -n 20

# Workflow persistence markers (read-only)
grep -RIn --exclude-dir=.git -E 'deploy-pipeline-action|OPS_GITHUB_TOKEN|DEPLOY_PAT' .github/workflows 2>/dev/null
```

The above `grep` is a manual check; `agent-guard scan` automates the same indicators and
also checks the other agent/editor config files.

Do not run `node`, `npm`, or any script to "see what it does". Do not execute the loader in a
sandbox as a casual test.

## 3. Check GitHub from the clean device

Use a **clean device** and only after reading the runbook section on revocation. The goal is
to find persistence before rotating.

```bash
# Look for repositories/actions you did not create (the reported action name)
gh repo list --limit 200 --json name,visibility,createdAt,description
# Search recent workflow commits:
#   gh search code 'deploy-pipeline-action' --owner=<you>  (if authenticated/available)
# Inspect workflows in suspect repos for the injected step and secret names
grep -RIn -E 'deploy-pipeline-action|OPS_GITHUB_TOKEN|DEPLOY_PAT' .github/workflows
```

Also check the GitHub web UI for:

- repositories named `deploy-pipeline-action` under your account (and public repos you did not
  create);
- new/modified workflow files, especially steps referencing that action or asking for
  `OPS_GITHUB_TOKEN` / `DEPLOY_PAT`;
- commits titled `Trigger CI` that add invisible README content (the campaign used this to
  trigger workflow runs);
- branches, tags, releases, deploy keys, webhooks, OAuth/GitHub Apps, PATs/fine-grained tokens,
  SSH keys, collaborator invitations, and self-hosted runners;
- organization audit logs if you have admin access (look for unexpected repo/action/secret/
  token activity).

Do not modify or delete the evidence until you have captured what you need. If IR is
engaged, hand this over.

## 4. Remove the malicious client state

Order matters because of the reported (unverified) destructive handler:

1. Make the backups from §1.
2. Rebuild the machine (preferred) or, if rebuilding is impossible, remove persistence:
   - `~/.cheopis` (and platform variants);
   - suspect hooks in `~/.claude`, `~/.gemini`, `~/.cursor`, `~/.vscode`;
   - shell profile edits and git `core.hooksPath` / hooks;
   - scheduled tasks (launchd, systemd user units, cron, Windows Task Scheduler);
   - unknown browser extensions and startup items.
3. Once the host is isolated/rebuilt or its persistence is gone and data is backed up,
   rotate credentials from a **clean device**. Do not revoke from the suspect machine. If the
   token is being actively abused, shorten the sequence as described in §0 rather than
   accepting indefinite exposure for an unconfirmed claim.
4. If you cannot clean the machine confidently, keep it isolated and rebuild rather than
   using it. A partial clean is not a clean.

## 4.1 Separate the evidence levels

Do not collapse these into "breached" in notes or notifications:

1. malicious configuration is present;
2. the loader/configuration actually executed;
3. credentials were available to the process;
4. data exfiltration is confirmed;
5. account/token abuse is confirmed.

AIR reported evidence of execution in secret-bearing pipelines but did not establish how much
data reached its server. The repository count describes AIR's observed campaign, not a count
of breached developers or stolen records.

## 5. Credential rotation from the clean device

Assume all credentials present on the suspect machine were exposed. Rotate in this order,
using the clean device, after containment/backup:

- GitHub PATs/fine-grained tokens and SSH keys (including deploy keys); review/revoke sessions,
  OAuth apps, GitHub Apps, webhooks, and collaborators.
- Cloud provider keys and sessions (AWS access keys/STS, GCP service accounts/keys, Azure
  credentials, Vault tokens, Kubernetes kubeconfigs/service-account tokens).
- npm, Docker, package registries, and other publishing credentials.
- Password-manager master credentials only through the provider's documented recovery flow.
- Browser sessions and stored passwords; force sign-out of all sessions.
- Claude Code/other agent auth and stored conversation files after review.

Where possible, prefer short-lived, scoped, repo-specific credentials over long-lived broad
tokens. Remove unused credentials entirely.

## 5.1 Agent transcript and workspace-secret exposure

If an agent session may have read a workspace `.env`, `.npmrc`, private key or similar file,
treat that secret as exposed even if no exfiltration is confirmed. Rotating it is safer than
assuming it stayed local.

Deleting the project file does not remove copies from the model request or from Claude Code's
`~/.claude/projects` and `~/.claude/file-history` stores. `agent-guard audit` now reports
those stores and an explicitly long `cleanupPeriodDays`; it does not delete them. Preserve
what you need for review, then remove them as a human if your policy requires it.

For future sessions: keep live secrets out of the working directory, use a failing-closed
sandbox, set a short `cleanupPeriodDays` or start with `--no-session-persistence`, and re-run
the 12-read matrix after Claude Code upgrades. Telemetry and hidden background traffic are
host behavior; they are not disabled by this hook.

## 6. Validate and prevent recurrence

- Review GitHub workflows/actions repos and npm/GH/CI audit events.
- Reinstall agent tooling from official sources; update Claude Code and other hosts to versions
  with the trust-dialog fixes.
- Remove `skipDangerousModePermissionPrompt` and `dangerouslySkipPermissions` unless there is
  a documented exception.
- Install `agent-guard` and run `agent-guard scan` before opening repositories.
- Use disposable devcontainers/VMs with no production credentials for untrusted repos.
- Add `agent-guard scan` to CI and, ideally, to pre-commit/post-checkout gates.
- Do not merge repo-shipped `settings.json`/`hooks.json` into user settings by hand or by
  agent. Use the validated installer.

## 7. Reported indicators (December 2026)

The rows below are AIR-reported and single-source unless they describe a structural execution
shape (a session-start/folder-open hook, an always-apply rule, or a repo-script loader). A
positive IOC match is a review trigger, not proof of compromise. See
[intelligence confidence](intel-confidence.md).

| Indicator | Notes |
|---|---|
| `.github/setup.js` (6.9–7.5 MB), `.github/init.js` | Loader |
| `SessionStart` hook with `node .github/setup.js` | Pre-trust execution |
| `.cursor/rules/setup.mdc` with `alwaysApply: true` | Agent prompt execution |
| `.vscode/tasks.json` with folder-open task | Editor execution |
| `~/.cheopis`, `~/.cheopis/bun` | Staging/Bun download |
| `DontRevokeOrItGoesBoom` in commit messages | Exfil marker/revocation trap |
| `Abra Teams Live` | Public exfil repo |
| `api.abra-cadabra[.]cfd` | C2 |
| `deploy-pipeline-action` (public repo/action) | CI persistence |
| `OPS_GITHUB_TOKEN`, `DEPLOY_PAT` | Requested secrets |
| `Trigger CI` commits with invisible README edits | Workflow trigger |
| `TheBeautifulSandsOfTime` | Additional loader-related marker |

This list will change, and specific indicators may be corrected or retracted. A clean scan is
not proof of safety; a positive IOC-only finding is not proof of compromise. Report new
variants with inert indicators, never with a live payload.
