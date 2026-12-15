# Legacy Claude Code hook pack

This directory contains the original bash/jq guardrails. It is kept for existing installs
and for reference. **New installs should use the Rust binary and `agent-guard install`.**

- `settings.json` is generated from `policies/guardrails.json` by
  `agent-guard render-claude-settings --output claude-code/settings.json`. Do not hand-edit.
- `hooks.json` and `scripts/*.sh` are POSIX-only and require `jq`. They do not cover the
  December 2026 AI Hulud SessionStart/config-poisoning path; the scanner and hook in the Rust
  binary do.
- The scanner recognizes verified legacy guard scripts and reports them as `INFO`, not as
  malicious. If a legacy guard is modified and loses its expected markers, it is treated as an
  unknown executable hook.
- When upgrading, run `agent-guard install`. After verifying the new hook, retire only the
  agent-guard entries in `~/.claude/hooks.json` (or `.claude/hooks.json`) and remove the old
  `scripts/` directory. Do not delete unrelated hooks.
