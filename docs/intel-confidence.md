# Threat-intelligence confidence: AI Hulud (December 2026)

**Date:** 2026-12-15
**Purpose:** separate independently established mechanism from single-source campaign
reporting, so the guardrails are not load-bearing on unverified details.
**Companion docs:** [threat model](threat-model.md), [security review](security-review-2026-12.md),
[incident response](incident-response.md)

## 1. Short version

The **mechanism** is established independently of AIR's campaign report: repository-scoped
agent configuration can execute code when a project is opened/trusted, before the agent
proposes any tool call. That is documented host behavior and was the subject of
CVE-2025-59536 / GHSA-ph6w-f82w-28w6.

The **campaign** is credible but, as of this writing, predominantly **single-source**:

- The repository/account counts are AIR's observed counts. No independent measurement is
  quoted by the coverage reviewed here.
- Attribution to a distinct "AI Hulud" operator, its relationship to the Shai-Hulud family,
  and the specific delivery details are AIR's analysis.
- Several IOCs (file names, sizes, domains, repo/action names, commit markers) come from AIR.
- The claim that revoking a token triggers a destructive handler is **not independently
  confirmed**. One careful secondary analysis notes that AIR attributes the wipe-on-revocation
  behavior to *earlier reporting*, making it second-hand even within the claim chain.
- Secondary articles largely restate AIR. Multiple articles are not multiple independent
  observations.

The controls in this repository are therefore designed around the mechanism and structural
detection, with campaign IOCs as optional, replaceable review triggers.

## 2. Confidence table

| Claim | Confidence | Basis | Effect on this repo |
|---|---|---|---|
| Repository-scoped agent config can execute code at session start/folder open | **High** | Host documentation; CVE-2025-59536; independent security research | Core design: pre-open scanner, install gate, config-write guard |
| `PreToolUse` cannot observe `SessionStart` execution | **High** | Hook event semantics; documented lifecycle | We do not claim pre-tool hooks prevent it |
| Trust dialogs are a security boundary in patched hosts | **High** | Vendor advisory and hook docs | Encourage patched hosts; scanner runs before trust |
| Dev machines hold valuable credentials | **High** | General security fact | Credential-read guard and least-privilege guidance |
| ~385 repos / ~50 accounts; 345 in 44 minutes on 7 Dec; later 400+ | **Low to medium** | AIR's observations; no independent count quoted | Not used by detection logic; may be cited as "AIR reported" |
| `.github/setup.js` 6.9–7.5 MB; `.github/init.js`; 424-byte action | **Low to medium** | AIR analysis of builds | Size/name heuristics are review triggers, not proof |
| `deploy-pipeline-action`, `OPS_GITHUB_TOKEN`, `DEPLOY_PAT` | **Low to medium** | AIR report | Included as reported IOCs; can be removed/changed if retracted |
| `DontRevokeOrItGoesBoom`, `Abra Teams Live`, `api.abra-cadabra[.]cfd`, `~/.cheopis`, `TheBeautifulSandsOfTime` | **Low to medium** | AIR report; secondary coverage | Included as reported IOCs with qualified wording |
| Commit messages/dates copied to hide changes | **Low to medium** | AIR report | Scanner checks history markers; push-time comparison is a manual check |
| Revocation triggers `rm -rf ~/`-style wipe | **Low / unverified** | AIR report, attributed to earlier reporting; not independently reproduced | Incident runbook treats as high-impact but unverified and does not delay containment indefinitely |
| No vendor/GitHub advisory existed at publication | **Observed absence, not proof** | Coverage reviewed 15 Dec; we did not independently contact vendors | Absence of an advisory is not evidence of falsity; a vendor advisory is not required for a malicious-config technique |
| Domain registered 26 Aug; zero VirusTotal detections at publication | **Low relevance** | Registration age/VT absence are weak signals | Not used as evidence of safety or compromise |

## 3. What the evidence does and does not establish

- **Planted configuration ≠ credential theft.** A malicious hook is visible in the repository;
  whether any developer opened it, whether the loader executed, and whether secrets left the
  machine are separate questions. AIR reported evidence of loader execution in secret-bearing
  pipelines but could not establish how much data reached its server.
- **A noisy room is not a measurement.** Hacker News points, reposts, and syndicated articles
  measure attention, not incident count or attribution.
- **Absence of a vendor advisory is not refutation.** It may mean the vendors had no
  independent telemetry, considered it a configuration/security-hygiene issue, were still
  investigating, or had not responded publicly. It also may mean the campaign is narrower or
  different than reported. It does not change the mechanism.
- **Domain age and zero detections are weak evidence.** New domains often have no reputation
  yet; legitimate-looking infrastructure does not make a config file harmless.
- **Attribution is the hardest claim.** "AI Hulud", "new operator", Shai-Hulud lineage, and
  the exact victim/account counts are the parts most likely to change with more evidence.

### 3.1 Other tool names in the loader

AIR reported that the loader's code also names other tools (including Windsurf, Aider, GitHub
Copilot instruction handling and OpenCode) but that it had **not** observed configurations
planted for those tools. Our decision to add Copilot, OpenCode, Hermes and Junie coverage is
therefore precautionary and mechanism-based: these hosts have native executable-config or
hook surfaces, regardless of whether the December campaign used them. It is not evidence
that those tools were actually targeted in the reported campaign.

## 4. Why the controls remain justified under uncertainty

Even if the December campaign's counts are inflated or some IOCs are wrong, the following is
still true and worth defending against:

1. A repository you clone can ship a `SessionStart` hook or editor task that runs before
   agent approval. This predates and is independent of AI Hulud.
2. An agent can be prompt-injected into reading credentials or writing its own guardrail
   configuration. The config-write and credential-read guards address that regardless of any
   campaign.
3. The cost of these controls is low: one local binary, scanning before opening, and a
   human-run installer. The cost of a missed pre-trust execution is high.
4. The detection logic does **not** depend only on IOCs. Structural checks (event/command
   shape, `alwaysApply` rules, folder-open tasks, `.github` scripts, credential+network
   patterns, project MCP/devcontainer commands) work on any campaign variant using the same
   execution paths.

If a specific IOC is retracted, the corresponding checks can be removed or downgraded without
removing the structural protections. If the wipe-on-revocation claim is retracted, only the
incident-response ordering needs to be simplified.

## 5. Operational consequences

- **IOC-only findings are review triggers, not proof.** A legitimate project could use the
  name `deploy-pipeline-action` or mention a marker in documentation. The scanner reports
  the finding with a qualified message; a human should inspect the surrounding context.
- **Do not delay token revocation indefinitely because of a single unverified claim.** The
  wipe claim is high-impact and worth planning around, but an active stolen token is also
  harmful. The runbook gives a risk-balanced order: isolate, preserve/back up, assess, and
  rotate from a clean device; if the token is actively being abused, containment/rotation may
  need to happen sooner. Treat the claim as a risk signal, not a certainty.
- **Use evidence levels in incident notes:** planted config, loader execution, available
  secret, verified exfiltration, and confirmed account abuse are different findings. Do not
  collapse them into "breached."
- **CVE-2025-59536 is not proof of the December campaign.** It independently establishes a
  pre-trust execution mechanism and the existence of a vendor patch. The December counts and
  attribution still need separate evidence.

## 6. Evidence that would materially change this assessment

- A GitHub/Anthropic/Google/Microsoft/Anysphere advisory or incident report confirming the
  campaign, its scale, or affected repositories.
- Independent telemetry from a second security vendor (not a rewrite of AIR) measuring
  repositories, loader hashes, executions, or exfiltration.
- Public file hashes/YARA with independent validation, and GitHub audit-log or organization
  confirmations.
- A retraction or correction of specific counts/IOCs; confirmation or refutation of the
  wipe-on-revocation behavior.
- Independent measurement of active repositories (deduplicated, distinguishing forks, stale
  copies, and the later "all but three" claim).

## 7. Sources reviewed

- AIR Research Lab, "AI Hulud" (10 Dec 2026; updated 11 and 14 Dec 2026):
  https://www.air.security/blog-posts/ai-hulud
- Brandefense, "AI Hulud Poisons Repository Agent Settings" (13 Dec 2026) — explicitly frames
  the count as AIR's observed campaign and notes AIR attributes wipe-on-revocation to earlier
  reporting: https://brandefense.io/security-news/ai-hulud-agent-configuration-campaign/
- HOL, "AI Hulud worm plants credential stealer in GitHub repos for AI agents" (11 Dec 2026):
  https://hol.org/blog/ai-hulud-agent-worm
- HelixML Threat Watch (10 Dec 2026): https://www.helixml.tech/threat-watch/i/ai-hulud-shai-hulud-variant-github-repos-stolen-tokens-plant-agent-config-files-that-run-credential-stealer-when-ai-agen
- Cyware Daily Threat Intelligence, 14 Dec 2026:
  https://www.cyware.com/resources/threat-briefings/daily-threat-briefing/cyware-daily-threat-intelligence-december-14-2026
- Maccus, "AI Hulud rigs 345 GitHub projects..." (notes no vendor statement found):
  https://maccus.fr/en/ai-hulud-claude-code-hooks/
- CVE-2025-59536 / GHSA-ph6w-f82w-28w6 and ATR-2026-00523 (mechanism, separate incident):
  https://agentthreatrule.org/en/rules/ATR-2026-00523,
  https://github.com/anthropics/claude-code/security/advisories/GHSA-ph6w-f82w-28w6
- Claude Code hooks and permissions documentation:
  https://code.claude.com/docs/en/hooks, https://code.claude.com/docs/en/permissions

We reviewed these sources; we did not independently contact the vendors, reproduce the
loader, or measure GitHub repository counts.
