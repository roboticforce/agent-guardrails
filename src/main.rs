use agent_guard::audit::audit;
use agent_guard::findings::{Finding, Report, Severity};
use agent_guard::guard::{evaluate_input, Decision, Host};
use agent_guard::install::{install, InstallOptions, OpenCodeApi, Scope};
use agent_guard::policy::embedded_policy;
use agent_guard::scan::{ScanOptions, Scanner};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const HELP: &str = r#"agent-guard - guardrails and config poisoning scanner for AI coding agents

USAGE:
  agent-guard scan [PATH] [OPTIONS]
  agent-guard audit [OPTIONS]
  agent-guard hook --host <claude|codex|gemini|copilot|opencode|hermes|junie>
  agent-guard install [--host <host>] [OPTIONS]
  agent-guard render-claude-settings [--output PATH]
  agent-guard version
  agent-guard help

COMMANDS:
  scan PATH          Inspect a project for poisoned agent/editor configuration
                     (SessionStart hooks, .cursor rules, VS Code tasks, MCP
                     servers, workflows, .github loaders, credential exfiltration).
                     Run this BEFORE opening a cloned repo with an agent.
  audit              Inspect this machine's global agent config, shell startup
                     files, and AI Hulud staging directories.
  hook               Host pre-tool adapter. Reads the host's JSON envelope on
                     stdin and exits 2 to deny. Supported host names: claude,
                     codex, gemini, copilot, opencode, hermes, junie. Installed
                     by `install`; can also be wired manually.
  install            Install the guard's own hook into the chosen host config.
                     Default host is claude. Also supports codex, gemini,
                     copilot, opencode, hermes, junie. Validates the target,
                     refuses poisoned config, backs up, and writes atomically.
  render-claude-settings [--output PATH]
                     Print the static Claude Code settings (permissions.deny)
                     from the embedded policy. Used to regenerate
                     claude-code/settings.json. With --output, writes UTF-8
                     directly (avoiding PowerShell's > encoding).
  version            Print the version.
  help               Show this help.

SCAN / AUDIT OPTIONS:
  --json             Emit machine-readable JSON.
  --fail-on LEVEL    Exit 1 if any finding is at or above LEVEL:
                     high (default), critical, medium, low, info, any, none.
  --recursive        Also scan nested project configs (monorepos). Off by default.
  --no-history       Skip the read-only git-history marker check.
  --home PATH        (audit only) Audit this directory as HOME.
  --quiet            Suppress per-finding output; keep the summary and exit code.

INSTALL OPTIONS:
  --host HOST        claude (default), codex, gemini, copilot, opencode, hermes,
                     junie. Copilot covers Copilot CLI, VS Code Copilot agent
                     mode, and Copilot in JetBrains. Hermes/Junie are user-level
                     (use --scope global).
  --scope SCOPE      project (default) or global.
  --root PATH        Project root for --scope project (default: current dir).
  --home PATH        Home directory for --scope global.
  --exe PATH         Binary to invoke from the hook (default: this executable).
  --opencode-api A   OpenCode plugin API: v2 (default) or v1 (legacy).
  --hermes-config P  Hermes config path (for a named profile). Only with --host hermes.
  --dry-run          Print the generated config to stdout; write nothing.
  --force            Install even if the existing config has critical findings.
                     Only use after reviewing and removing the findings.

EXIT CODES:
  scan/audit: 0 clean at the threshold, 1 findings at/above threshold, 2 error.
  hook:       0 allow, 2 deny. Every supported host treats exit 2 as a block.
  install:    0 success, 1 refused or failed, 2 usage.

EXAMPLES:
  agent-guard scan .
  agent-guard scan . --fail-on critical --json
  agent-guard audit
  agent-guard install --scope global
  agent-guard install --host copilot --scope project
  agent-guard install --host opencode --scope global
  agent-guard install --host hermes --scope global
  agent-guard install --scope project --dry-run
  echo '{"tool_name":"Bash","tool_input":{"command":"node .github/setup.js"}}' \
    | agent-guard hook --host claude
"#;

fn main() -> ExitCode {
    install_panic_hook();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = run(&args);
    ExitCode::from(code)
}

/// A panic in a security hook must not become a fail-open "non-blocking hook error".
/// Every supported host treats exit code 2 from a pre-tool hook as a block.
fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        // Avoid echoing arbitrary panic payloads/commands. Location is enough for triage.
        let location = info
            .location()
            .map(|location| format!("{}:{}", location.file(), location.line()))
            .unwrap_or_else(|| "unknown location".to_string());
        let _ = writeln!(
            std::io::stderr(),
            "BLOCKED by agent-guard [internal.panic]: agent-guard internal panic at {location}; failing closed"
        );
        std::process::exit(2);
    }));
}

fn run(args: &[String]) -> u8 {
    match args.first().map(String::as_str) {
        None | Some("help") | Some("--help") | Some("-h") => {
            print!("{HELP}");
            0
        }
        Some("version") | Some("--version") | Some("-V") => {
            println!("agent-guard {}", env!("CARGO_PKG_VERSION"));
            0
        }
        Some("scan") => run_scan(&args[1..]),
        Some("audit") => run_audit(&args[1..]),
        Some("hook") => run_hook(&args[1..]),
        Some("install") => run_install(&args[1..]),
        Some("render-claude-settings") => run_render_claude_settings(&args[1..]),
        Some(other) => {
            eprintln!("agent-guard: unknown command {other:?}\n");
            eprint!("{HELP}");
            2
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum FailGate {
    None,
    AtLeast(Severity),
}

impl FailGate {
    fn parse(value: &str) -> Option<FailGate> {
        match value.trim().to_ascii_lowercase().as_str() {
            "none" | "off" => Some(FailGate::None),
            "any" => Some(FailGate::AtLeast(Severity::Info)),
            other => Severity::parse(other).map(FailGate::AtLeast),
        }
    }

    fn should_fail(self, report: &Report) -> bool {
        match self {
            FailGate::None => false,
            FailGate::AtLeast(threshold) => report.has_at_or_above(threshold),
        }
    }
}

fn run_render_claude_settings(args: &[String]) -> u8 {
    let mut output: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--output" => {
                i += 1;
                let Some(value) = args.get(i) else {
                    eprintln!("agent-guard render-claude-settings: --output needs a path");
                    return 2;
                };
                output = Some(PathBuf::from(value));
            }
            "--help" | "-h" => {
                print!("{HELP}");
                return 0;
            }
            arg => {
                eprintln!("agent-guard render-claude-settings: unknown option {arg}");
                return 2;
            }
        }
        i += 1;
    }
    let policy = match embedded_policy() {
        Ok(policy) => policy,
        Err(err) => {
            eprintln!("agent-guard: embedded policy failed to load: {err}");
            return 1;
        }
    };
    let value = json!({
        "permissions": {
            "deny": policy.claude_deny_rules()
        }
    });
    let text = match serde_json::to_string_pretty(&value) {
        Ok(text) => format!("{text}\n"),
        Err(err) => {
            eprintln!("agent-guard: could not serialize settings: {err}");
            return 1;
        }
    };
    match output {
        Some(path) => {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    if let Err(err) = std::fs::create_dir_all(parent) {
                        eprintln!("agent-guard: could not create {}: {err}", parent.display());
                        return 1;
                    }
                }
            }
            match std::fs::write(&path, text.as_bytes()) {
                Ok(()) => {
                    eprintln!("agent-guard: wrote {}", path.display());
                    0
                }
                Err(err) => {
                    eprintln!("agent-guard: could not write {}: {err}", path.display());
                    1
                }
            }
        }
        None => {
            print!("{text}");
            0
        }
    }
}

fn run_scan(args: &[String]) -> u8 {
    let mut path: Option<PathBuf> = None;
    let mut json_output = false;
    let mut fail_gate = FailGate::AtLeast(Severity::High);
    let mut options = ScanOptions::default();
    let mut quiet = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_output = true,
            "--quiet" => quiet = true,
            "--recursive" => options.recursive = true,
            "--no-history" => options.include_history = false,
            "--fail-on" => {
                i += 1;
                let Some(value) = args.get(i) else {
                    eprintln!("agent-guard scan: --fail-on needs a level");
                    return 2;
                };
                match FailGate::parse(value) {
                    Some(gate) => fail_gate = gate,
                    None => {
                        eprintln!("agent-guard scan: invalid --fail-on level {value:?}");
                        return 2;
                    }
                }
            }
            "--help" | "-h" => {
                print!("{HELP}");
                return 0;
            }
            arg if arg.starts_with("--") => {
                eprintln!("agent-guard scan: unknown option {arg}");
                return 2;
            }
            arg => {
                if path.is_some() {
                    eprintln!("agent-guard scan: multiple paths supplied");
                    return 2;
                }
                path = Some(PathBuf::from(arg));
            }
        }
        i += 1;
    }
    let root = path.unwrap_or_else(|| PathBuf::from("."));
    if !root.exists() {
        eprintln!("agent-guard scan: path does not exist: {}", root.display());
        return 2;
    }
    if !root.is_dir() {
        eprintln!(
            "agent-guard scan: path is not a directory: {}. Scan the repository root.",
            root.display()
        );
        return 2;
    }
    let report = Scanner::new().scan_project(&root, &options);
    if json_output {
        print_json_report(&report, &root);
    } else {
        print_report(&report, &root, quiet);
    }
    if fail_gate.should_fail(&report) {
        1
    } else {
        0
    }
}

fn run_audit(args: &[String]) -> u8 {
    let mut json_output = false;
    let mut fail_gate = FailGate::AtLeast(Severity::High);
    let mut quiet = false;
    let mut home: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_output = true,
            "--quiet" => quiet = true,
            "--fail-on" => {
                i += 1;
                let Some(value) = args.get(i) else {
                    eprintln!("agent-guard audit: --fail-on needs a level");
                    return 2;
                };
                match FailGate::parse(value) {
                    Some(gate) => fail_gate = gate,
                    None => {
                        eprintln!("agent-guard audit: invalid --fail-on level {value:?}");
                        return 2;
                    }
                }
            }
            "--home" => {
                i += 1;
                let Some(value) = args.get(i) else {
                    eprintln!("agent-guard audit: --home needs a path");
                    return 2;
                };
                home = Some(PathBuf::from(value));
            }
            "--help" | "-h" => {
                print!("{HELP}");
                return 0;
            }
            arg => {
                eprintln!("agent-guard audit: unknown option {arg}");
                return 2;
            }
        }
        i += 1;
    }
    let home = match home.or_else(agent_guard::util::home_dir) {
        Some(home) => home,
        None => {
            eprintln!("agent-guard audit: could not determine HOME; pass --home");
            return 2;
        }
    };
    if !home.is_dir() {
        eprintln!(
            "agent-guard audit: home is not a directory: {}",
            home.display()
        );
        return 2;
    }
    let report = audit(&home);
    if json_output {
        print_json_report(&report, &home);
    } else {
        print_report(&report, &home, quiet);
    }
    if fail_gate.should_fail(&report) {
        1
    } else {
        0
    }
}

fn run_hook(args: &[String]) -> u8 {
    let mut host: Option<Host> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--host" => {
                i += 1;
                let Some(value) = args.get(i) else {
                    eprintln!("agent-guard hook: --host needs a value");
                    return 2;
                };
                host = Host::parse(value);
                if host.is_none() {
                    eprintln!("agent-guard hook: unknown host {value:?}");
                    return 2;
                }
            }
            "--help" | "-h" => {
                print!("{HELP}");
                return 0;
            }
            arg => {
                eprintln!("agent-guard hook: unknown option {arg}");
                return 2;
            }
        }
        i += 1;
    }
    let Some(_host) = host else {
        eprintln!(
            "agent-guard hook: --host is required (claude, codex, gemini, copilot, opencode, hermes, junie)"
        );
        return 2;
    };

    // Read at most 2 MB. A huge hook envelope is treated as a denial, not parsed.
    let mut input = String::new();
    let mut stdin = std::io::stdin().take(2 * 1024 * 1024 + 1);
    if let Err(err) = stdin.read_to_string(&mut input) {
        return emit_deny(
            "hook.read-error",
            &format!("could not read hook input: {err}"),
        );
    }
    if input.len() > 2 * 1024 * 1024 {
        return emit_deny("hook.input-too-large", "hook input is larger than 2 MB");
    }
    if input.trim().is_empty() {
        return emit_deny(
            "hook.empty-input",
            "hook received empty input; failing closed",
        );
    }
    match evaluate_input(&input) {
        Ok(Decision::Allow) => 0,
        Ok(Decision::Deny { rule_id, reason }) => emit_deny(&rule_id, &reason),
        Err(err) => emit_deny("hook.parse-error", &format!("failing closed: {err}")),
    }
}

fn emit_deny(rule_id: &str, reason: &str) -> u8 {
    // Claude, Codex, Gemini, Copilot, Hermes and Junie all treat exit code 2 from a
    // pre-tool hook as a block. Hermes/Junie explicitly support fail-closed configuration.
    eprintln!("BLOCKED by agent-guard [{rule_id}]: {reason}");
    2
}

fn run_install(args: &[String]) -> u8 {
    let mut options = InstallOptions::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--scope" => {
                i += 1;
                let Some(value) = args.get(i) else {
                    eprintln!("agent-guard install: --scope needs a value");
                    return 2;
                };
                match Scope::parse(value) {
                    Some(scope) => options.scope = scope,
                    None => {
                        eprintln!("agent-guard install: invalid scope {value:?} (project|global)");
                        return 2;
                    }
                }
            }
            "--root" => {
                i += 1;
                let Some(value) = args.get(i) else {
                    eprintln!("agent-guard install: --root needs a path");
                    return 2;
                };
                options.root = Some(PathBuf::from(value));
            }
            "--home" => {
                i += 1;
                let Some(value) = args.get(i) else {
                    eprintln!("agent-guard install: --home needs a path");
                    return 2;
                };
                options.home = Some(PathBuf::from(value));
            }
            "--exe" => {
                i += 1;
                let Some(value) = args.get(i) else {
                    eprintln!("agent-guard install: --exe needs a path");
                    return 2;
                };
                options.executable = Some(PathBuf::from(value));
            }
            "--host" => {
                i += 1;
                let Some(value) = args.get(i) else {
                    eprintln!("agent-guard install: --host needs a value");
                    return 2;
                };
                match Host::parse(value) {
                    Some(host) => options.host = host,
                    None => {
                        eprintln!(
                            "agent-guard install: unknown host {value:?} (claude|codex|gemini|copilot|opencode|hermes|junie)"
                        );
                        return 2;
                    }
                }
            }
            "--opencode-api" => {
                i += 1;
                let Some(value) = args.get(i) else {
                    eprintln!("agent-guard install: --opencode-api needs a value (v1|v2)");
                    return 2;
                };
                match OpenCodeApi::parse(value) {
                    Some(api) => options.opencode_api = api,
                    None => {
                        eprintln!("agent-guard install: invalid OpenCode API {value:?} (v1|v2)");
                        return 2;
                    }
                }
            }
            "--hermes-config" => {
                i += 1;
                let Some(value) = args.get(i) else {
                    eprintln!("agent-guard install: --hermes-config needs a path");
                    return 2;
                };
                options.hermes_config = Some(PathBuf::from(value));
            }
            "--dry-run" => options.dry_run = true,
            "--force" => options.force = true,
            "--help" | "-h" => {
                print!("{HELP}");
                return 0;
            }
            arg => {
                eprintln!("agent-guard install: unknown option {arg}");
                return 2;
            }
        }
        i += 1;
    }

    match install(&options) {
        Ok(result) => {
            if options.dry_run {
                print!("{}", result.contents);
                eprintln!(
                    "agent-guard: dry run; would write {}",
                    result.target.display()
                );
            } else {
                println!(
                    "agent-guard: {} config {}",
                    result.host.as_str(),
                    if result.wrote {
                        "written"
                    } else {
                        "already up to date"
                    }
                );
                println!("  target: {}", result.target.display());
                if let Some(backup) = &result.backup {
                    println!("  backup: {}", backup.display());
                }
                if result.host == Host::Claude {
                    println!("  new deny rules: {}", result.added_deny);
                }
                println!("  hook command: {}", result.hook_command);
            }
            for warning in &result.warnings {
                eprintln!(
                    "warning [{}] {}: {}",
                    warning.severity.label(),
                    warning.rule,
                    warning.message
                );
            }
            for finding in &result.overridden {
                eprintln!(
                    "WARNING: installed with --force despite critical finding [{}] {}",
                    finding.rule, finding.message
                );
            }
            if !options.dry_run {
                if result.host == Host::Claude {
                    if let Some(parent) = result.target.parent() {
                        let legacy = parent.join("hooks.json");
                        if legacy.exists() {
                            eprintln!(
                                "note: legacy hooks file still exists at {}. After verifying the new hook, retire its agent-guard entries to avoid running two generations.",
                                legacy.display()
                            );
                        }
                    }
                }
                eprintln!(
                    "agent-guard: verify with `agent-guard scan . --fail-on high` before trusting a repository, and see docs/incident-response.md if you suspect exposure."
                );
            }
            0
        }
        Err(err) => {
            eprintln!("agent-guard install: {err}");
            1
        }
    }
}

fn print_report(report: &Report, root: &Path, quiet: bool) {
    if !quiet {
        for finding in &report.findings {
            print_finding(finding, root);
        }
    }
    let count = |threshold: Severity| {
        report
            .findings
            .iter()
            .filter(|f| f.severity == threshold)
            .count()
    };
    println!(
        "Summary: {} critical, {} high, {} medium, {} low, {} info; {} file(s) scanned",
        count(Severity::Critical),
        count(Severity::High),
        count(Severity::Medium),
        count(Severity::Low),
        count(Severity::Info),
        report.scanned.len()
    );
    for note in &report.notes {
        println!("Note: {note}");
    }
}

fn print_finding(finding: &Finding, root: &Path) {
    let path = finding
        .path
        .as_ref()
        .map(|path| display_path(path, root))
        .unwrap_or_else(|| "<config>".to_string());
    println!("[{}] {}  {}", finding.severity.label(), finding.rule, path);
    println!("  {}", finding.message);
    if let Some(location) = &finding.location {
        println!("  at: {location}");
    }
    if let Some(evidence) = &finding.evidence {
        println!("  evidence: {evidence}");
    }
    if let Some(remediation) = &finding.remediation {
        println!("  fix: {remediation}");
    }
}

fn display_path(path: &Path, root: &Path) -> String {
    path.strip_prefix(root)
        .map(|rel| rel.to_string_lossy().into_owned())
        .unwrap_or_else(|_| path.to_string_lossy().into_owned())
}

fn print_json_report(report: &Report, root: &Path) {
    let findings: Vec<Value> = report
        .findings
        .iter()
        .map(|finding| {
            json!({
                "rule": finding.rule,
                "severity": finding.severity.as_str(),
                "path": finding.path.as_ref().map(|path| display_path(path, root)),
                "location": finding.location,
                "message": finding.message,
                "evidence": finding.evidence,
                "remediation": finding.remediation,
            })
        })
        .collect();
    let value = json!({
        "findings": findings,
        "scanned": report.scanned.iter().map(|path| display_path(path, root)).collect::<Vec<_>>(),
        "notes": report.notes,
        "worst": report.worst().map(Severity::as_str),
    });
    match serde_json::to_string_pretty(&value) {
        Ok(text) => println!("{text}"),
        Err(err) => eprintln!("agent-guard: could not serialize report: {err}"),
    }
}
