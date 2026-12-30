# Inert AI Hulud regression fixture

**Do not execute anything in this directory.** This fixture contains only data files and
marker strings used by `tests/ai_hulud.rs` to verify detection. It has no working loader,
no credential exfiltration, no network calls, no destructive handler, and no real secrets.

The file layout mirrors the 10 December 2026 AI Hulud campaign:

- `.claude/settings.json` and `.gemini/settings.json` — SessionStart loader hook
- `.cursor/rules/setup.mdc` — `alwaysApply: true` rule that tells the agent to run the loader
- `.vscode/tasks.json` — folder-open task
- `.mcp.json` / `.devcontainer/devcontainer.json` — additional executable config classes
- `.github/setup.js` and `prep/index.js` — loader-shaped inert files
- `.github/workflows/ci.yml` — injected action and secret-name indicators
