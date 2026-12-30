# Policies

[`guardrails.json`](guardrails.json) is the single source of truth for executable policy:

- `command_rules[]` — regex rules evaluated by the pre-tool hook against shell commands
  (destructive infrastructure commands, AI Hulud loader/egress, credential access including
  bare/obfuscated `.env` reads, config writes/deletes, guard self-disable, persistence
  pivots);
- `claude.permissions_deny[]` — static Claude Code defense-in-depth rules, also used by
  `agent-guard install` and rendered into `claude-code/settings.json`.

The Rust binary embeds this file at build time (`include_str!`). Editing a repository does
not change the policy used by an installed hook. Do not hand-edit
`claude-code/settings.json`; regenerate it:

```bash
cargo run -- render-claude-settings --output claude-code/settings.json
```

The Markdown files in this directory explain each domain and its rationale. For the
December 2026 AI Hulud threat and the agent-config/credential rules, see
[`docs/threat-model.md`](../docs/threat-model.md) and
[`docs/security-review-2026-12.md`](../docs/security-review-2026-12.md).
