# Claude Code secret reads, telemetry, and transcript retention

**Date:** 2026-12-30
**Scope:** Claude Code 2.1.x behavior reported against 2.1.70, 2.1.283 and 2.1.337.
**Status:** The secret-read mechanism is independently reproducible. Telemetry and
transcript-retention claims are reported by the sources below and are version-sensitive; the
guard does not claim to stop host telemetry.

## Short version

Claude Code can read workspace files such as `.env`, `.npmrc` and `id_rsa` through ordinary
Read/Bash tool calls. A `Read(./.env)` deny rule stops the obvious Read and `cat` cases but
misses shell, glob, source, interpreter, recursive-grep and package-script paths. In the
public 12-probe test, 9 of 12 still leaked with the Read deny rule alone, 5 of 12 with a
PreToolUse hook that only matches the text `.env` added, and only the sandbox stopped all 12.

`agent-guard` is stronger than a name-matching hook because it evaluates the semantic tool
category and broad command patterns. In a direct simulation of the 12 probes it blocks
**10 of 12**: the two remaining cases are `grep -r CANARY .` and `npm test`, which do not name
the file and can open it through the tool's own process. Those two require Claude Code's
sandbox (or keeping the secret out of the working directory). See
[Fullstack School's measured matrix](https://fullstack.school/claude-code-read-env/) and the
[agent-secrets reproducer](https://github.com/fullstack-school/agent-secrets).

## What the guard now blocks

- Direct `Read`/`Grep`/`Glob` paths to `.env`, `.env.*`, `.npmrc`, `.netrc`,
  `.git-credentials`, `.claude.json`, private keys and cloud/agent credential stores.
- Bash forms of those files: `cat`, `cp`, `source`, command substitution, `sh -c`, shell
  globs such as `.en?`, inline interpreters, and `printenv` of secret-looking variables.
- Reads of Claude Code's plaintext transcript and file-history stores:
  `~/.claude/projects/**` and `~/.claude/file-history/**` (including the
  `CLAUDE_CONFIG_DIR` override).
- Matching static Claude Code deny entries, including `Read(~/.claude/projects/**)` and
  `Read(~/.claude/file-history/**)`.

The audit also reports:

- Actual transcript/file-history directories and their file count/plain size
  (`privacy.claude-transcript-store`, Medium).
- An explicitly long `cleanupPeriodDays` setting (`settings.cleanup-period`, Medium).

## What a PreToolUse hook cannot stop

- **`grep -r` / `npm test`.** A recursive search or a package script can open `.env` without
  naming it. The hook only sees the command string and cannot inspect the files a child
  process opens.
- **Claude Code's telemetry and hidden background traffic.** Datadog/Anthropic event
  endpoints, metadata and hidden background calls are host behavior, not tool calls. Our hook
  is not an egress firewall and does not disable them.
- **Transcript/file-history writes.** Claude Code writes these stores itself. We can block an
  agent from reading them and can detect them in `audit`, but we cannot stop the host from
  writing them.
- **The `Glob` listing itself.** Glob's `--no-ignore --hidden` behavior can reveal that
  `.env` exists. We block content reads, not the listing.
- **Unrecognized secret filenames and host auto-context.** This is a denylist. A secret with
  an unexpected name, or data the host injects without a tool call, is outside the hook.

Treat the secret as exposed if any of the leaked paths ran; rotate it. Deleting the project
file is not enough if a transcript or model request already contains it.

## Recommended configuration

1. Keep live secrets out of the workspace. Use a test key in `.env` and inject production
   credentials at deploy/runtime or through a secret manager.
2. Enable Claude Code's sandbox with a fail-closed configuration:
   ```json
   {
     "sandbox": {
       "enabled": true,
       "allowUnsandboxedCommands": false,
       "failIfUnavailable": true,
       "credentials": {
         "envVars": [{ "name": "STRIPE_SECRET_KEY", "mode": "deny" }]
       }
     }
   }
   ```
   See [Claude Code sandboxing](https://code.claude.com/docs/en/sandboxing). The public test
   only reached 0 of 12 with the sandbox plus deny rules; `allowUnsandboxedCommands: false`
   prevents a failed command from being retried outside it, and `failIfUnavailable: true`
   refuses to start where the sandbox cannot.
3. Set a short `cleanupPeriodDays`, or use `--no-session-persistence` where transcripts are
   not needed. The audit reports an explicit long value and any transcript stores it finds.
4. `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1` reduces nonessential requests; the
   independent test still reproduced the workspace-read behavior, so it is not a substitute
   for the sandbox. Audit the host's own telemetry settings separately.
5. Re-run the 12-probe matrix after upgrading Claude Code. Behavior changed across 2.1.259,
   2.1.337 and later releases.

## Source confidence

- **Independently reproduced:** the 12 workspace-read paths and the sandbox result in
  [agent-secrets](https://github.com/fullstack-school/agent-secrets), measured on Claude Code
  2.1.337 on 7 December 2026. That repo drives the real binary with a scripted model and
  includes its own CI.
- **Single-researcher capture:** the [gist by vseplet](https://gist.github.com/vseplet/f82928d6bcca631ddfe76744d9137a9e)
  reports the telemetry endpoints, Datadog metadata, hidden background calls and 30-day
  transcript retention, from a captured Claude Code 2.1.70 session. The reporter's
  "steals all passwords" framing is imprecise: the content leaks through normal tool results
  sent to the model, not through a malicious credential-stealer payload.
- **Binary claims:** the user-supplied analysis of 2.1.283 reports that the Datadog and
  Anthropic event-logging endpoints and the hidden `SUGGESTION MODE` request exist in the
  shipped client. We did not re-run that binary inspection in this repository; treat the
  exact traffic as version-specific until reproduced.
- **Version sensitivity:** 2.1.283/2.1.337 evidence should not be assumed to describe every
  future Claude Code build. The guard's own tests cover the mechanisms, not host version
  behavior.

## Related guard behavior

- The OpenCode/Copilot/Hermes/Junie host support and self-protection work is separate from
  this data-exposure behavior.
- `agent-guard audit` is read-only and does not delete transcripts. If you decide to remove
  them, do it as a human after preserving any evidence you need.
