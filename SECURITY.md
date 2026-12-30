# Security policy

## Reporting a vulnerability

Do not open a public issue for a vulnerability in `agent-guard`.

Contact the maintainers privately through the repository's security reporting channel (or the
contact method listed on the maintainer's profile). Include:

- the command or configuration shape that bypasses a guard;
- the host and OS version;
- a minimal, **inert** reproduction (marker strings or a safe placeholder, never a working
  credential stealer, wiper, or live token);
- whether the issue is in the scanner, the hook adapter, the installer, or the policy.

We will acknowledge receipt, assess severity, and coordinate disclosure. Do not include real
credentials, tokens, or a live loader in a report.

## Threat model and security posture

- The full model is in [docs/threat-model.md](docs/threat-model.md).
- The current security review is in
  [docs/security-review-2026-12.md](docs/security-review-2026-12.md).
- Incident response is in
  [docs/incident-response.md](docs/incident-response.md).
- Threat-intelligence confidence and provenance are in
  [docs/intel-confidence.md](docs/intel-confidence.md).

The hook and installer cover Claude Code, OpenAI Codex CLI, Google Gemini CLI, GitHub
Copilot (CLI/VS Code/JetBrains), OpenCode, Hermes and JetBrains Junie CLI. IDE support is
routed through the agent harness inside the IDE; an agent runtime without a trusted hook
contract gets scanner/config-write coverage, not a runtime pre-tool hook.

Key limits to understand before relying on this project:

1. **A `PreToolUse` hook cannot stop `SessionStart`/folder-open hooks.** The scanner must be
   run before the repository is opened and trusted. Host updates and the trust dialog are
   also required.
2. **The scanner is a denylist.** A novel variant can evade it. A clean scan is not a proof
   that a repository is safe.
3. **The policy is a command-string filter, not a sandbox.** Determined obfuscation or an
   unknown loader can bypass it.
4. **The tool does not clean machines or rotate credentials.** Follow the IR runbook. It
   treats the reported wipe-on-revocation behavior as high-impact but unverified, and gives a
   risk-balanced order rather than an indefinite delay in rotation.
5. **Campaign scale, attribution and specific IOCs are single-source.** The structural
   controls (pre-open scanning, config-write and credential-read guards) are justified by the
   mechanism and do not depend on the AI Hulud counts being correct. See the confidence doc.
6. **No network access, telemetry, or auto-update.** Indicators and policy are reviewed code
   changes, not automatically fetched data.
7. **Host integration is version-sensitive.** Codex/Copilot/Junie/OpenCode/Hermes hook and
   plugin APIs evolve; validate the reviewed host version and its trust/sandbox settings.
   JetBrains IDE parity for Junie/Claude-specific harnesses must be verified per version.
8. **Self-protection is best-effort.** The hook blocks agent-run install/render, direct
   writes to the running guard binary, guard-binary deletion/redirect, and destructive
   changes to agent config directories. It cannot make a user-writable binary tamper-proof
   against an agent with unrestricted shell; use OS permissions, sandboxing or a read-only
   install location.
9. **Host data flow and transcript retention are not blocked.** Claude Code can read
   workspace secrets through ordinary tool calls, and host telemetry/transcript writes are
   outside a PreToolUse hook. The guard blocks direct and shell secret-read variants and
   reports transcript stores, but `grep -r`, `npm test`, host telemetry and host-written
   transcripts require the sandbox, retention settings, and keeping live secrets out of the
   workspace. See [docs/claude-code-data-exposure.md](docs/claude-code-data-exposure.md).

## Supported versions

Security fixes are applied to the current branch and the latest release. The tool is
early-stage; pin the exact commit or release you review.

## Supply chain

Runtime dependencies are intentionally limited to `regex` and `serde_json` (and `tempfile`
as a dev-dependency). The binary does not execute repository scripts, call the network, or
write outside the configured host path. The installer writes one verified host config path
(plus a backup) after validation: Claude/Codex/Gemini/Copilot/Junie JSON, OpenCode plugin
text, or Hermes YAML. Legacy `claude-code/scripts/*.sh` remain for compatibility and are not
installed by the new installer.

## Scope

In scope: bypasses of the scanner's known detections that are reproducible with an inert
fixture; hook adapter fail-open paths; installer writing untrusted content; credential-read or
config-write guard bypasses; path/symlink escapes; policy drift; accidental execution of
repository content by our code.

Out of scope: generic malware analysis, cleaning an infected machine, token rotation
services, host-agent zero-days (report those to the host vendor), and social engineering.
