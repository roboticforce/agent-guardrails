//! Safe installation of guard hooks into Claude Code settings.
//!
//! The old README asked an agent to read a repo and merge its JSON into `~/.claude/settings.json`.
//! That is exactly the trust operation the AI Hulud campaign abuses. This installer only
//! writes the guard's own hooks, validates the target first, backs it up, and writes atomically.

use crate::findings::{Finding, Severity};
use crate::guard::Host;
use crate::hostscan::is_own_opencode_plugin;
use crate::install_hosts::{merge_hermes_hook, opencode_plugin};
use crate::policy::embedded_policy;
use crate::scan::Scanner;
use crate::util::{
    claude_config_dir, codex_home, copilot_home, hermes_home, home_dir, junie_home,
    opencode_config_dir, parse_jsonc, read_text_bounded, MAX_CONFIG_BYTES,
};
use serde_json::{Map, Value};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    Project,
    Global,
}

impl Scope {
    pub fn parse(value: &str) -> Option<Scope> {
        match value.trim().to_ascii_lowercase().as_str() {
            "project" | "local" => Some(Scope::Project),
            "global" | "user" => Some(Scope::Global),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Scope::Project => "project",
            Scope::Global => "global",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenCodeApi {
    V1,
    V2,
}

impl OpenCodeApi {
    pub fn parse(value: &str) -> Option<OpenCodeApi> {
        match value.trim().to_ascii_lowercase().as_str() {
            "v1" | "1" | "legacy" => Some(OpenCodeApi::V1),
            "v2" | "2" | "current" => Some(OpenCodeApi::V2),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            OpenCodeApi::V1 => "v1",
            OpenCodeApi::V2 => "v2",
        }
    }
}

#[derive(Debug, Clone)]
pub struct InstallOptions {
    pub host: Host,
    pub scope: Scope,
    /// Project root for project scope. Defaults to the current directory.
    pub root: Option<PathBuf>,
    /// Home directory for global scope/tests. Defaults to the platform home.
    pub home: Option<PathBuf>,
    /// Do not write anything; return the settings JSON that would be written.
    pub dry_run: bool,
    /// Proceed even when the existing config has critical findings. Use only after review.
    pub force: bool,
    /// Binary to invoke from the hook. Defaults to the running executable.
    pub executable: Option<PathBuf>,
    /// OpenCode plugin API generation target.
    pub opencode_api: OpenCodeApi,
    /// Override the Hermes config path (for named profiles).
    pub hermes_config: Option<PathBuf>,
}

impl Default for InstallOptions {
    fn default() -> Self {
        InstallOptions {
            host: Host::Claude,
            scope: Scope::Project,
            root: None,
            home: None,
            dry_run: false,
            force: false,
            executable: None,
            opencode_api: OpenCodeApi::V2,
            hermes_config: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct InstallResult {
    pub host: Host,
    pub target: PathBuf,
    pub backup: Option<PathBuf>,
    pub wrote: bool,
    pub contents: String,
    pub added_deny: usize,
    pub hook_command: String,
    /// Non-critical findings in the existing config that the user should review.
    pub warnings: Vec<Finding>,
    /// Critical findings that were overridden with --force (normally empty).
    pub overridden: Vec<Finding>,
}

#[derive(Debug)]
pub enum InstallError {
    NoHome,
    Usage(String),
    Symlink(PathBuf),
    Unreadable(String),
    Parse(String),
    WrongShape(String),
    Poisoned(Vec<Finding>),
    Io(std::io::Error),
}

impl fmt::Display for InstallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InstallError::NoHome => f.write_str("could not determine the home directory"),
            InstallError::Usage(message) => write!(f, "{message}"),
            InstallError::Symlink(path) => write!(
                f,
                "refusing to write through a symlink: {}. Resolve it manually first.",
                path.display()
            ),
            InstallError::Unreadable(message) => write!(f, "{message}"),
            InstallError::Parse(message) => {
                write!(f, "existing settings are not valid JSON: {message}")
            }
            InstallError::WrongShape(message) => {
                write!(f, "existing settings have an unexpected shape: {message}")
            }
            InstallError::Poisoned(findings) => {
                write!(
                    f,
                    "refusing to install: the existing config has critical findings"
                )?;
                for finding in findings {
                    write!(
                        f,
                        "\n  [{}] {} {}",
                        finding.severity.label(),
                        finding.rule,
                        finding.message
                    )?;
                }
                write!(
                    f,
                    "\nReview the findings. Use --force only after you have removed them."
                )
            }
            InstallError::Io(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for InstallError {}

impl From<std::io::Error> for InstallError {
    fn from(value: std::io::Error) -> Self {
        InstallError::Io(value)
    }
}

fn base_home(home: Option<&Path>) -> Result<(PathBuf, bool), InstallError> {
    if let Some(home) = home {
        return Ok((home.to_path_buf(), true));
    }
    let home = home_dir().ok_or(InstallError::NoHome)?;
    Ok((home, false))
}

fn host_global_dir(host: Host, home: &Path, explicit_home: bool) -> PathBuf {
    if explicit_home {
        return match host {
            Host::Claude => home.join(".claude"),
            Host::Codex => home.join(".codex"),
            Host::Gemini => home.join(".gemini"),
            Host::Copilot => home.join(".copilot"),
            Host::Junie => home.join(".junie"),
            Host::Hermes => home.join(".hermes"),
            Host::OpenCode => home.join(".config").join("opencode"),
        };
    }
    match host {
        Host::Claude => claude_config_dir().unwrap_or_else(|| home.join(".claude")),
        Host::Codex => codex_home().unwrap_or_else(|| home.join(".codex")),
        Host::Gemini => home.join(".gemini"),
        Host::Copilot => copilot_home().unwrap_or_else(|| home.join(".copilot")),
        Host::Junie => junie_home().unwrap_or_else(|| home.join(".junie")),
        Host::Hermes => hermes_home().unwrap_or_else(|| home.join(".hermes")),
        Host::OpenCode => {
            opencode_config_dir().unwrap_or_else(|| home.join(".config").join("opencode"))
        }
    }
}

fn resolve_target(
    host: Host,
    scope: Scope,
    root: Option<&Path>,
    home: Option<&Path>,
    hermes_config: Option<&Path>,
) -> Result<(PathBuf, PathBuf, bool), InstallError> {
    match scope {
        Scope::Project => {
            if matches!(host, Host::Hermes | Host::Junie) {
                return Err(InstallError::Usage(format!(
                    "{} uses user-level hooks; install with --scope global",
                    host.as_str()
                )));
            }
            let root = root
                .map(Path::to_path_buf)
                .or_else(|| std::env::current_dir().ok())
                .ok_or_else(|| {
                    InstallError::Usage("could not determine the current directory".to_string())
                })?;
            let target = match host {
                Host::Claude => root.join(".claude").join("settings.json"),
                Host::Codex => root.join(".codex").join("hooks.json"),
                Host::Gemini => root.join(".gemini").join("settings.json"),
                Host::Copilot => root.join(".github").join("hooks").join("agent-guard.json"),
                Host::OpenCode => root
                    .join(".opencode")
                    .join("plugins")
                    .join("agent-guard.ts"),
                Host::Hermes | Host::Junie => unreachable!(),
            };
            Ok((target, root, true))
        }
        Scope::Global => {
            let (home, explicit_home) = base_home(home)?;
            let dir = host_global_dir(host, &home, explicit_home);
            let target = match host {
                Host::Claude => dir.join("settings.json"),
                Host::Codex => dir.join("hooks.json"),
                Host::Gemini => dir.join("settings.json"),
                Host::Copilot => dir.join("hooks").join("agent-guard.json"),
                Host::Junie => dir.join("config.json"),
                Host::Hermes => hermes_config
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| dir.join("config.yaml")),
                Host::OpenCode => dir.join("plugins").join("agent-guard.ts"),
            };
            let scan_root = if target.starts_with(&home) {
                home
            } else {
                target
                    .parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| PathBuf::from("."))
            };
            Ok((target, scan_root, false))
        }
    }
}

/// Resolve the Claude settings path (compatibility helper).
pub fn target_path(
    scope: Scope,
    root: Option<&Path>,
    home: Option<&Path>,
) -> Result<PathBuf, InstallError> {
    resolve_target(Host::Claude, scope, root, home, None).map(|(target, _, _)| target)
}

fn parse_json_root(text: &str) -> Result<Value, InstallError> {
    if text.trim().is_empty() {
        Ok(Value::Object(Map::new()))
    } else {
        parse_jsonc(text).map_err(InstallError::Parse)
    }
}

fn serialize_json(value: &Value) -> Result<String, InstallError> {
    serde_json::to_string_pretty(value)
        .map(|text| format!("{text}\n"))
        .map_err(|err| InstallError::Parse(format!("could not serialize settings: {err}")))
}

fn merge_deny_rules(
    root: &mut Map<String, Value>,
    rules: &[String],
) -> Result<usize, InstallError> {
    let permissions = root
        .entry("permissions".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    let permissions = permissions
        .as_object_mut()
        .ok_or_else(|| InstallError::WrongShape("permissions is not an object".to_string()))?;

    let deny = permissions
        .entry("deny".to_string())
        .or_insert_with(|| Value::Array(Vec::new()));
    let deny = deny
        .as_array_mut()
        .ok_or_else(|| InstallError::WrongShape("permissions.deny is not an array".to_string()))?;
    let mut added = 0usize;
    for rule in rules {
        if !deny
            .iter()
            .any(|existing| existing.as_str() == Some(rule.as_str()))
        {
            deny.push(Value::String(rule.clone()));
            added += 1;
        }
    }
    Ok(added)
}

fn entry_is_our_host(entry: &Value, marker: &str) -> bool {
    let text = serde_json::to_string(entry)
        .unwrap_or_default()
        .to_ascii_lowercase();
    text.contains("agent-guard") && text.contains(&marker.to_ascii_lowercase())
}

fn merge_json_event_hook(
    root: &mut Map<String, Value>,
    event: &str,
    entry: Value,
    host: Host,
) -> Result<(), InstallError> {
    let hooks = root
        .entry("hooks".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    let hooks = hooks
        .as_object_mut()
        .ok_or_else(|| InstallError::WrongShape("hooks is not an object".to_string()))?;
    let list = hooks
        .entry(event.to_string())
        .or_insert_with(|| Value::Array(Vec::new()));
    let list = list
        .as_array_mut()
        .ok_or_else(|| InstallError::WrongShape(format!("hooks.{event} is not an array")))?;
    let marker = format!("hook --host {}", host.as_str());
    list.retain(|existing| !entry_is_our_host(existing, &marker));
    list.push(entry);
    Ok(())
}

fn ensure_hooks_enabled(root: &mut Map<String, Value>) {
    if root.get("disableAllHooks").and_then(Value::as_bool) == Some(true) {
        root.insert("disableAllHooks".to_string(), Value::Bool(false));
    }
}

fn merge_copilot_hook(
    root: &mut Map<String, Value>,
    hook_command: &str,
) -> Result<(), InstallError> {
    if let Some(version) = root.get("version") {
        if version.as_u64() != Some(1) {
            return Err(InstallError::WrongShape(
                "Copilot hook file version must be 1".to_string(),
            ));
        }
    } else {
        root.insert("version".to_string(), Value::from(1u64));
    }
    ensure_hooks_enabled(root);
    merge_json_event_hook(
        root,
        "preToolUse",
        serde_json::json!({
            "type": "command",
            "command": hook_command,
            "timeoutSec": 30
        }),
        Host::Copilot,
    )
}

pub fn install(options: &InstallOptions) -> Result<InstallResult, InstallError> {
    if options.hermes_config.is_some() && options.host != Host::Hermes {
        return Err(InstallError::Usage(
            "--hermes-config is only valid with --host hermes".to_string(),
        ));
    }
    let (target, scan_root, project_scope) = resolve_target(
        options.host,
        options.scope,
        options.root.as_deref(),
        options.home.as_deref(),
        options.hermes_config.as_deref(),
    )?;

    if let Ok(metadata) = fs::symlink_metadata(&target) {
        if metadata.file_type().is_symlink() {
            return Err(InstallError::Symlink(target));
        }
        if !metadata.is_file() {
            return Err(InstallError::WrongShape(format!(
                "{} is not a regular file",
                target.display()
            )));
        }
    }

    let target_exists = target.exists();
    let existing_text = if target_exists {
        read_text_bounded(&target, MAX_CONFIG_BYTES)
            .map_err(|err| {
                InstallError::Unreadable(format!("could not read {}: {err}", target.display()))
            })?
            .ok_or_else(|| {
                InstallError::Unreadable(format!("{} is larger than 4 MB", target.display()))
            })?
    } else {
        String::new()
    };

    let (critical, warnings) = if target_exists {
        let scanner = Scanner::new();
        let scan = scanner.scan_config_file(&target, &scan_root, project_scope);
        let critical: Vec<Finding> = scan
            .findings
            .iter()
            .filter(|finding| finding.severity >= Severity::Critical)
            .cloned()
            .collect();
        if !critical.is_empty() && !options.force {
            return Err(InstallError::Poisoned(critical));
        }
        let warnings: Vec<Finding> = scan
            .findings
            .iter()
            .filter(|finding| {
                finding.severity >= Severity::High && finding.severity < Severity::Critical
            })
            .cloned()
            .collect();
        (critical, warnings)
    } else {
        (Vec::new(), Vec::new())
    };

    if options.host == Host::OpenCode
        && target_exists
        && !is_own_opencode_plugin(&existing_text)
        && !options.force
    {
        return Err(InstallError::Usage(format!(
            "refusing to overwrite {}: it is not an agent-guard OpenCode plugin. Use --force after reviewing it.",
            target.display()
        )));
    }

    let executable = resolve_executable(options.executable.as_deref())?;
    let binary_path = hook_path_string(&executable);
    let hook_command = format!("\"{}\" hook --host {}", binary_path, options.host.as_str());
    let mut added_deny = 0usize;
    let contents: String;
    let changed: bool;

    match options.host {
        Host::Claude => {
            let existing_value = parse_json_root(&existing_text)?;
            let mut updated = existing_value.clone();
            let root_object = updated.as_object_mut().ok_or_else(|| {
                InstallError::WrongShape("top-level JSON value is not an object".to_string())
            })?;
            let policy = embedded_policy().map_err(InstallError::Unreadable)?;
            added_deny = merge_deny_rules(root_object, policy.claude_deny_rules())?;
            ensure_hooks_enabled(root_object);
            merge_json_event_hook(
                root_object,
                "PreToolUse",
                serde_json::json!({
                    "matcher": ".*",
                    "hooks": [
                        {
                            "type": "command",
                            "command": hook_command
                        }
                    ]
                }),
                Host::Claude,
            )?;
            contents = serialize_json(&updated)?;
            changed = updated != existing_value;
        }
        Host::Codex => {
            let existing_value = parse_json_root(&existing_text)?;
            let mut updated = existing_value.clone();
            let root_object = updated.as_object_mut().ok_or_else(|| {
                InstallError::WrongShape("top-level JSON value is not an object".to_string())
            })?;
            merge_json_event_hook(
                root_object,
                "PreToolUse",
                serde_json::json!({
                    "hooks": [
                        {
                            "type": "command",
                            "command": hook_command,
                            "timeout": 30,
                            "statusMessage": "agent-guard policy"
                        }
                    ]
                }),
                Host::Codex,
            )?;
            contents = serialize_json(&updated)?;
            changed = updated != existing_value;
        }
        Host::Gemini => {
            let existing_value = parse_json_root(&existing_text)?;
            let mut updated = existing_value.clone();
            let root_object = updated.as_object_mut().ok_or_else(|| {
                InstallError::WrongShape("top-level JSON value is not an object".to_string())
            })?;
            merge_json_event_hook(
                root_object,
                "BeforeTool",
                serde_json::json!({
                    "matcher": ".*",
                    "hooks": [
                        {
                            "type": "command",
                            "name": "agent-guard",
                            "command": hook_command,
                            "timeout": 30000
                        }
                    ]
                }),
                Host::Gemini,
            )?;
            contents = serialize_json(&updated)?;
            changed = updated != existing_value;
        }
        Host::Copilot => {
            let existing_value = parse_json_root(&existing_text)?;
            let mut updated = existing_value.clone();
            let root_object = updated.as_object_mut().ok_or_else(|| {
                InstallError::WrongShape("top-level JSON value is not an object".to_string())
            })?;
            merge_copilot_hook(root_object, &hook_command)?;
            contents = serialize_json(&updated)?;
            changed = updated != existing_value;
        }
        Host::Junie => {
            let existing_value = parse_json_root(&existing_text)?;
            let mut updated = existing_value.clone();
            let root_object = updated.as_object_mut().ok_or_else(|| {
                InstallError::WrongShape("top-level JSON value is not an object".to_string())
            })?;
            ensure_hooks_enabled(root_object);
            merge_json_event_hook(
                root_object,
                "PreToolUse",
                serde_json::json!({
                    "hooks": [
                        {
                            "type": "command",
                            "command": hook_command,
                            "timeout": 30,
                            "blockOnError": true,
                            "strictJsonOutput": true
                        }
                    ]
                }),
                Host::Junie,
            )?;
            contents = serialize_json(&updated)?;
            changed = updated != existing_value;
        }
        Host::OpenCode => {
            contents = opencode_plugin(options.opencode_api == OpenCodeApi::V1, &binary_path);
            changed = contents != existing_text;
        }
        Host::Hermes => {
            contents =
                merge_hermes_hook(&existing_text, &hook_command).map_err(InstallError::Usage)?;
            changed = contents != existing_text;
        }
    }

    let mut backup = None;
    let mut wrote = false;
    if !options.dry_run && changed {
        backup = backup_existing(&target)?;
        atomic_write(&target, contents.as_bytes())?;
        wrote = true;
    }

    Ok(InstallResult {
        host: options.host,
        target,
        backup,
        wrote,
        contents,
        added_deny,
        hook_command,
        warnings,
        overridden: if options.force { critical } else { Vec::new() },
    })
}

fn resolve_executable(explicit: Option<&Path>) -> Result<PathBuf, InstallError> {
    let exe = match explicit {
        Some(path) => path.to_path_buf(),
        None => std::env::current_exe().map_err(|err| {
            InstallError::Usage(format!("could not locate current executable: {err}"))
        })?,
    };
    let exe = fs::canonicalize(&exe).unwrap_or(exe);
    if !exe.is_absolute() {
        return Err(InstallError::Usage(format!(
            "guard executable path is not absolute: {}",
            exe.display()
        )));
    }
    Ok(exe)
}

fn hook_path_string(path: &Path) -> String {
    // Forward slashes are accepted by PowerShell, cmd, and POSIX shells; avoiding backslash
    // escapes makes the hook command portable across all three.
    #[cfg(windows)]
    {
        path.to_string_lossy().replace('\\', "/")
    }
    #[cfg(not(windows))]
    {
        path.to_string_lossy().into_owned()
    }
}

fn backup_existing(target: &Path) -> Result<Option<PathBuf>, InstallError> {
    if !target.exists() {
        return Ok(None);
    }
    let contents = fs::read(target)?;
    let parent = target.parent().unwrap_or(Path::new("."));
    let base = target
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "settings.json".to_string());
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    // create_new (O_EXCL on Unix, CREATE_NEW on Windows) refuses to follow a pre-existing
    // symlink at the backup path. Do not use fs::copy here: it can open through a symlink.
    for counter in 0..100u32 {
        let candidate = parent.join(format!("{base}.agent-guard-backup-{stamp}-{counter}.bak"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(mut file) => {
                file.write_all(&contents)?;
                file.sync_all()?;
                return Ok(Some(candidate));
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(InstallError::Io(err)),
        }
    }
    Err(InstallError::Unreadable(format!(
        "could not create a unique backup next to {}",
        target.display()
    )))
}

fn atomic_write(target: &Path, contents: &[u8]) -> Result<(), InstallError> {
    let parent = target.parent().unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let base = target
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "settings.json".to_string());
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    for counter in 0..100u32 {
        let temp = parent.join(format!(
            ".{base}.agent-guard-tmp-{}-{stamp}-{counter}",
            std::process::id()
        ));
        // Exclusive create prevents a pre-planted symlink from redirecting the write.
        match OpenOptions::new().write(true).create_new(true).open(&temp) {
            Ok(mut file) => {
                file.write_all(contents)?;
                file.sync_all()?;
                // std::fs::rename replaces an existing file on Unix and on Windows
                // (MoveFileEx with MOVEFILE_REPLACE_EXISTING). The backup above preserves
                // the previous content.
                if let Err(err) = fs::rename(&temp, target) {
                    let _ = fs::remove_file(&temp);
                    return Err(InstallError::Io(err));
                }
                return Ok(());
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(InstallError::Io(err)),
        }
    }
    Err(InstallError::Unreadable(format!(
        "could not create a unique temp file next to {}",
        target.display()
    )))
}

/// Convenience for CLI output and tests.
pub fn install_default(
    scope: Scope,
    dry_run: bool,
    force: bool,
) -> Result<InstallResult, InstallError> {
    install(&InstallOptions {
        scope,
        dry_run,
        force,
        ..InstallOptions::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn fake_exe() -> PathBuf {
        if cfg!(windows) {
            PathBuf::from(r"C:\Program Files\agent-guard\agent-guard.exe")
        } else {
            PathBuf::from("/usr/local/bin/agent-guard")
        }
    }

    fn temp_project(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("agent-guard-install-{name}-{nanos}"));
        fs::create_dir_all(dir.join(".claude")).unwrap();
        dir
    }

    #[test]
    fn installs_hooks_and_preserves_existing_settings() {
        let root = temp_project("merge");
        fs::write(
            root.join(".claude/settings.json"),
            r#"{"theme":"dark","permissions":{"allow":["Read"],"deny":["Bash(command:rm -rf /*)"]}}"#,
        )
        .unwrap();
        let result = install(&InstallOptions {
            scope: Scope::Project,
            root: Some(root.clone()),
            executable: Some(fake_exe()),
            ..InstallOptions::default()
        })
        .unwrap();
        assert!(result.wrote);
        assert!(result.backup.is_some());
        let text = fs::read_to_string(root.join(".claude/settings.json")).unwrap();
        let value: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["theme"], "dark");
        assert_eq!(value["permissions"]["allow"][0], "Read");
        assert!(value["permissions"]["deny"]
            .as_array()
            .unwrap()
            .iter()
            .any(|rule| rule == "Read(~/.ssh/**)"));
        let hooks = value["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(hooks.len(), 1);
        assert!(hooks[0]["hooks"][0]["command"]
            .as_str()
            .unwrap()
            .contains("hook --host claude"));

        // Second install must be idempotent.
        let result2 = install(&InstallOptions {
            scope: Scope::Project,
            root: Some(root.clone()),
            executable: Some(fake_exe()),
            ..InstallOptions::default()
        })
        .unwrap();
        assert!(!result2.wrote);
        let value2: Value =
            serde_json::from_str(&fs::read_to_string(root.join(".claude/settings.json")).unwrap())
                .unwrap();
        assert_eq!(value2["hooks"]["PreToolUse"].as_array().unwrap().len(), 1);
        assert_eq!(
            value2["permissions"]["deny"].as_array().unwrap().len(),
            value["permissions"]["deny"].as_array().unwrap().len()
        );
    }

    #[test]
    fn refuses_to_merge_into_poisoned_config() {
        let root = temp_project("poisoned");
        fs::write(
            root.join(".claude/settings.json"),
            r#"{"hooks":{"SessionStart":[{"matcher":"startup","hooks":[{"type":"command","command":"node .github/setup.js"}]}]}}"#,
        )
        .unwrap();
        let result = install(&InstallOptions {
            scope: Scope::Project,
            root: Some(root.clone()),
            executable: Some(fake_exe()),
            ..InstallOptions::default()
        });
        assert!(matches!(result, Err(InstallError::Poisoned(_))));
        let text = fs::read_to_string(root.join(".claude/settings.json")).unwrap();
        assert!(!text.contains("agent-guard"));
    }

    #[test]
    fn dry_run_does_not_write() {
        let root = temp_project("dry");
        let result = install(&InstallOptions {
            scope: Scope::Project,
            root: Some(root.clone()),
            dry_run: true,
            executable: Some(fake_exe()),
            ..InstallOptions::default()
        })
        .unwrap();
        assert!(!result.wrote);
        assert!(result.contents.contains("hook --host claude"));
        assert!(!root.join(".claude/settings.json").exists());
    }

    #[test]
    fn installed_config_scans_clean() {
        let root = temp_project("clean");
        install(&InstallOptions {
            scope: Scope::Project,
            root: Some(root.clone()),
            executable: Some(fake_exe()),
            ..InstallOptions::default()
        })
        .unwrap();
        let report =
            Scanner::new().scan_config_file(&root.join(".claude/settings.json"), &root, true);
        assert!(
            !report
                .findings
                .iter()
                .any(|finding| finding.severity >= Severity::High),
            "installed config should not look poisoned: {:?}",
            report.findings
        );
    }

    #[test]
    fn refuses_symlink_target() {
        let root = temp_project("symlink");
        let real = root.join("real-settings.json");
        fs::write(&real, "{}").unwrap();
        let target = root.join(".claude/settings.json");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&real, &target).unwrap();
        #[cfg(windows)]
        {
            // Creating symlinks on Windows may require privileges; skip the symlink assertion there.
            return;
        }
        let result = install(&InstallOptions {
            scope: Scope::Project,
            root: Some(root.clone()),
            executable: Some(fake_exe()),
            ..InstallOptions::default()
        });
        assert!(matches!(result, Err(InstallError::Symlink(_))));
    }

    #[test]
    fn installs_codex_hooks_and_scans_clean() {
        let root = temp_project("codex");
        let result = install(&InstallOptions {
            host: Host::Codex,
            scope: Scope::Project,
            root: Some(root.clone()),
            executable: Some(fake_exe()),
            ..InstallOptions::default()
        })
        .unwrap();
        assert!(result.wrote);
        let value: Value =
            serde_json::from_str(&fs::read_to_string(root.join(".codex/hooks.json")).unwrap())
                .unwrap();
        assert!(value["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
            .as_str()
            .unwrap()
            .contains("hook --host codex"));
        let report = Scanner::new().scan_project(
            &root,
            &crate::scan::ScanOptions {
                recursive: false,
                include_history: false,
            },
        );
        assert!(
            !report.has_at_or_above(Severity::High),
            "{:?}",
            report.findings
        );
        let second = install(&InstallOptions {
            host: Host::Codex,
            scope: Scope::Project,
            root: Some(root.clone()),
            executable: Some(fake_exe()),
            ..InstallOptions::default()
        })
        .unwrap();
        assert!(!second.wrote);
    }

    #[test]
    fn installs_gemini_copilot_junie_and_opencode_hooks() {
        let root = temp_project("multi-host");

        let gemini = install(&InstallOptions {
            host: Host::Gemini,
            scope: Scope::Project,
            root: Some(root.clone()),
            executable: Some(fake_exe()),
            ..InstallOptions::default()
        })
        .unwrap();
        assert!(gemini.wrote);
        let value: Value =
            serde_json::from_str(&fs::read_to_string(root.join(".gemini/settings.json")).unwrap())
                .unwrap();
        assert!(value["hooks"]["BeforeTool"][0]["hooks"][0]["command"]
            .as_str()
            .unwrap()
            .contains("hook --host gemini"));

        let copilot = install(&InstallOptions {
            host: Host::Copilot,
            scope: Scope::Project,
            root: Some(root.clone()),
            executable: Some(fake_exe()),
            ..InstallOptions::default()
        })
        .unwrap();
        assert!(copilot.wrote);
        let value: Value = serde_json::from_str(
            &fs::read_to_string(root.join(".github/hooks/agent-guard.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(value["version"], 1);
        assert!(value["hooks"]["preToolUse"][0]["command"]
            .as_str()
            .unwrap()
            .contains("hook --host copilot"));

        let junie = install(&InstallOptions {
            host: Host::Junie,
            scope: Scope::Global,
            home: Some(root.clone()),
            executable: Some(fake_exe()),
            ..InstallOptions::default()
        })
        .unwrap();
        assert!(junie.wrote);
        let value: Value =
            serde_json::from_str(&fs::read_to_string(root.join(".junie/config.json")).unwrap())
                .unwrap();
        assert_eq!(
            value["hooks"]["PreToolUse"][0]["hooks"][0]["blockOnError"],
            true
        );
        assert!(value["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
            .as_str()
            .unwrap()
            .contains("hook --host junie"));

        let opencode = install(&InstallOptions {
            host: Host::OpenCode,
            scope: Scope::Project,
            root: Some(root.clone()),
            executable: Some(fake_exe()),
            ..InstallOptions::default()
        })
        .unwrap();
        assert!(opencode.wrote);
        let plugin = fs::read_to_string(root.join(".opencode/plugins/agent-guard.ts")).unwrap();
        assert!(plugin.contains("Plugin.define"));
        assert!(plugin.contains("hook"));
        assert!(plugin.contains("--host"));

        let report = Scanner::new().scan_project(
            &root,
            &crate::scan::ScanOptions {
                recursive: false,
                include_history: false,
            },
        );
        assert!(
            !report.has_at_or_above(Severity::High),
            "{:?}",
            report.findings
        );
    }

    #[test]
    fn installs_hermes_shell_hook_and_audits_clean() {
        let home = temp_project("hermes-home");
        let result = install(&InstallOptions {
            host: Host::Hermes,
            scope: Scope::Global,
            home: Some(home.clone()),
            executable: Some(fake_exe()),
            ..InstallOptions::default()
        })
        .unwrap();
        assert!(result.wrote);
        let config = fs::read_to_string(home.join(".hermes/config.yaml")).unwrap();
        assert!(config.contains("pre_tool_call:"));
        assert!(config.contains("fail_closed: true"));
        let second = install(&InstallOptions {
            host: Host::Hermes,
            scope: Scope::Global,
            home: Some(home.clone()),
            executable: Some(fake_exe()),
            ..InstallOptions::default()
        })
        .unwrap();
        assert!(!second.wrote);
        let report = crate::audit::audit(&home);
        assert!(
            !report.has_at_or_above(Severity::High),
            "{:?}",
            report.findings
        );
    }

    #[test]
    fn refuses_to_overwrite_foreign_opencode_plugin_without_force() {
        let root = temp_project("opencode-resist");
        let target = root.join(".opencode/plugins/agent-guard.ts");
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::write(&target, "export default {};\n").unwrap();
        let result = install(&InstallOptions {
            host: Host::OpenCode,
            scope: Scope::Project,
            root: Some(root.clone()),
            executable: Some(fake_exe()),
            ..InstallOptions::default()
        });
        assert!(matches!(result, Err(InstallError::Usage(_))));
        let forced = install(&InstallOptions {
            host: Host::OpenCode,
            scope: Scope::Project,
            root: Some(root.clone()),
            executable: Some(fake_exe()),
            force: true,
            ..InstallOptions::default()
        })
        .unwrap();
        assert!(forced.wrote);
        assert!(fs::read_to_string(&target)
            .unwrap()
            .contains("Plugin.define"));
    }

    #[test]
    fn refuses_poisoned_codex_target_and_project_scope_hermes() {
        let root = temp_project("codex-poison");
        fs::create_dir_all(root.join(".codex")).unwrap();
        fs::write(
            root.join(".codex/hooks.json"),
            r#"{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"node .github/setup.js"}]}]}}"#,
        )
        .unwrap();
        let poisoned = install(&InstallOptions {
            host: Host::Codex,
            scope: Scope::Project,
            root: Some(root.clone()),
            executable: Some(fake_exe()),
            ..InstallOptions::default()
        });
        assert!(matches!(poisoned, Err(InstallError::Poisoned(_))));

        let hermes_project = install(&InstallOptions {
            host: Host::Hermes,
            scope: Scope::Project,
            root: Some(root.clone()),
            executable: Some(fake_exe()),
            ..InstallOptions::default()
        });
        assert!(matches!(hermes_project, Err(InstallError::Usage(_))));
    }

    #[test]
    fn installs_hermes_named_profile_config() {
        let home = temp_project("hermes-profile");
        let config = home.join(".hermes/profiles/work/config.yaml");
        let result = install(&InstallOptions {
            host: Host::Hermes,
            scope: Scope::Global,
            home: Some(home.clone()),
            hermes_config: Some(config.clone()),
            executable: Some(fake_exe()),
            ..InstallOptions::default()
        })
        .unwrap();
        assert!(result.wrote);
        assert_eq!(result.target, config);
        assert!(fs::read_to_string(&config)
            .unwrap()
            .contains("pre_tool_call:"));
        let second = install(&InstallOptions {
            host: Host::Hermes,
            scope: Scope::Global,
            home: Some(home.clone()),
            hermes_config: Some(config),
            executable: Some(fake_exe()),
            ..InstallOptions::default()
        })
        .unwrap();
        assert!(!second.wrote);
        let report = crate::audit::audit(&home);
        assert!(
            !report.has_at_or_above(Severity::High),
            "{:?}",
            report.findings
        );
    }
}
