//! Project-level scanner for agent/editor configuration poisoning.

use crate::findings::{Finding, Report, Severity};
use crate::hooksense::{
    analyze_cursor_rule, analyze_hook, analyze_mcp_servers, analyze_referenced_script,
    analyze_settings_keys, analyze_tasks_json, analyze_workflow, collect_hooks, is_workflow_path,
    known_loader_candidates, referenced_scripts, safe_read_config, Detector,
};
use crate::hostscan::{
    analyze_codex_config_toml, analyze_copilot_agent, analyze_hermes_config, analyze_hermes_plugin,
    analyze_instruction_text, analyze_opencode_config, analyze_opencode_package,
    analyze_opencode_plugin,
};
use crate::util::{
    parse_jsonc, path_to_slash, read_text_bounded, redact_evidence, MAX_CONFIG_BYTES,
};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone)]
pub struct ScanOptions {
    /// Scan nested subdirectories for agent config. Off by default: hosts load config from
    /// the project root, and nested test fixtures would otherwise cause noise.
    pub recursive: bool,
    /// Run read-only `git log` lookups for the AI Hulud commit marker.
    pub include_history: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        ScanOptions {
            recursive: false,
            include_history: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConfigKind {
    JsonSettings,
    CursorRule,
    CursorLegacy,
    TasksJson,
    McpJson,
    Workflow,
    LoaderCandidate,
    Devcontainer,
    Text,
    CodexConfig,
    CopilotAgent,
    InstructionFile,
    OpenCodeConfig,
    OpenCodePlugin,
    OpenCodePackage,
    HermesConfig,
    HermesPlugin,
}

fn is_junie_project_config(path: &Path) -> bool {
    let slash = path_to_slash(path).to_ascii_lowercase();
    slash == ".junie/config.json" || slash.ends_with("/.junie/config.json")
}

fn is_hermes_project_config(path: &Path) -> bool {
    let slash = path_to_slash(path).to_ascii_lowercase();
    slash.ends_with(".hermes/config.yaml")
}

fn read_config_text(path: &Path, root: &Path, report: &mut Report) -> Option<String> {
    match safe_read_config(path, root) {
        Ok(Some(text)) => Some(text),
        Ok(None) => None,
        Err(err) => {
            report.push(
                Finding::new(
                    "config.unreadable",
                    Severity::High,
                    format!("Refusing to read config: {err}"),
                )
                .at(path),
            );
            None
        }
    }
}

pub struct Scanner {
    detector: Detector,
}

impl Scanner {
    pub fn new() -> Self {
        Scanner {
            detector: Detector::new(),
        }
    }

    pub fn scan_project(&self, root: &Path, options: &ScanOptions) -> Report {
        let mut report = Report::new();
        let root = if root.as_os_str().is_empty() {
            Path::new(".")
        } else {
            root
        };
        if !root.is_dir() {
            report.note(format!("scan root is not a directory: {}", root.display()));
            return report;
        }
        let files = self.discover(root, options.recursive);
        for (path, kind) in files {
            self.scan_one(&path, kind, root, true, &mut report);
        }

        if options.include_history {
            self.scan_git_history(root, &mut report);
        }

        // Referenced scripts may be reached from multiple configs. Analyze each once.
        report.dedup();
        report.sort();
        report
    }

    /// Scan one configuration file (used by `install` before merging into existing settings).
    pub fn scan_config_file(&self, path: &Path, root: &Path, project_scope: bool) -> Report {
        let mut report = Report::new();
        if let Some(kind) = self.kind_for(path) {
            self.scan_one(path, kind, root, project_scope, &mut report);
        } else {
            report.note(format!(
                "{} is not a recognized agent config file",
                path.display()
            ));
        }
        report.dedup();
        report.sort();
        report
    }

    fn kind_for(&self, path: &Path) -> Option<ConfigKind> {
        let slash = path_to_slash(path).to_ascii_lowercase();
        let file_name = slash.rsplit('/').next().unwrap_or(&slash);
        if slash.contains(".github/hooks/") && slash.ends_with(".json") {
            return Some(ConfigKind::JsonSettings);
        }
        if slash.contains(".github/agents/") {
            return Some(ConfigKind::CopilotAgent);
        }
        if slash.ends_with(".github/copilot-instructions.md")
            || slash.contains(".github/instructions/")
        {
            return Some(ConfigKind::InstructionFile);
        }
        if slash.ends_with(".github/copilot/settings.json")
            || slash.ends_with(".github/copilot/settings.local.json")
        {
            return Some(ConfigKind::JsonSettings);
        }
        if slash.ends_with(".github/mcp.json") || slash.ends_with(".vscode/mcp.json") {
            return Some(ConfigKind::McpJson);
        }
        if slash.contains(".copilot/hooks/") && slash.ends_with(".json") {
            return Some(ConfigKind::JsonSettings);
        }
        if slash.ends_with(".copilot/settings.json") {
            return Some(ConfigKind::JsonSettings);
        }
        if slash.contains(".opencode/plugins/")
            || slash.contains(".opencode/plugin/")
            || slash.contains(".config/opencode/plugins/")
            || slash.contains(".config/opencode/plugin/")
        {
            if slash.ends_with(".ts")
                || slash.ends_with(".js")
                || slash.ends_with(".mjs")
                || slash.ends_with(".cjs")
            {
                return Some(ConfigKind::OpenCodePlugin);
            }
            if slash.ends_with("/package.json") {
                return Some(ConfigKind::OpenCodePackage);
            }
            return Some(ConfigKind::Text);
        }
        if slash.ends_with(".opencode/package.json")
            || slash.ends_with(".config/opencode/package.json")
        {
            return Some(ConfigKind::OpenCodePackage);
        }
        if file_name == "opencode.json" || file_name == "opencode.jsonc" {
            return Some(ConfigKind::OpenCodeConfig);
        }
        if slash.contains(".hermes/") && slash.ends_with("/config.yaml") {
            return Some(ConfigKind::HermesConfig);
        }
        if slash.contains(".hermes/plugins/")
            || slash.contains(".hermes/hooks/")
            || slash.contains(".hermes/agent-hooks/")
        {
            if slash.ends_with(".py") || slash.ends_with(".sh") {
                return Some(ConfigKind::HermesPlugin);
            }
            return Some(ConfigKind::Text);
        }
        if slash.ends_with(".junie/config.json") {
            return Some(ConfigKind::JsonSettings);
        }
        if slash.contains(".junie/extensions/") && slash.ends_with("/hooks/hooks.json") {
            return Some(ConfigKind::JsonSettings);
        }
        if slash.ends_with(".cursorrules") {
            return Some(ConfigKind::CursorLegacy);
        }
        if slash.contains("/.cursor/rules/") || slash.ends_with(".mdc") {
            return Some(ConfigKind::CursorRule);
        }
        if slash.ends_with("/.vscode/tasks.json")
            || slash.ends_with(".vscode/tasks.json")
            || slash.ends_with("/code/user/tasks.json")
            || slash.ends_with("/code - insiders/user/tasks.json")
            || slash.ends_with("/cursor/user/tasks.json")
            || slash.ends_with("/vscodium/user/tasks.json")
        {
            return Some(ConfigKind::TasksJson);
        }
        if slash.ends_with("/.mcp.json")
            || slash.ends_with(".mcp.json")
            || slash.ends_with("/.cursor/mcp.json")
        {
            return Some(ConfigKind::McpJson);
        }
        if slash.ends_with("/.devcontainer/devcontainer.json")
            || slash.ends_with(".devcontainer/devcontainer.json")
        {
            return Some(ConfigKind::Devcontainer);
        }
        if slash.contains("/.github/workflows/")
            && (slash.ends_with(".yml") || slash.ends_with(".yaml"))
        {
            return Some(ConfigKind::Workflow);
        }
        if slash.ends_with("/.github/setup.js")
            || slash.ends_with("/.github/init.js")
            || slash.ends_with("/prep/index.js")
        {
            return Some(ConfigKind::LoaderCandidate);
        }
        if slash.ends_with("/.claude/settings.json")
            || slash.ends_with("/.claude/settings.local.json")
            || slash.ends_with("/.claude/hooks.json")
            || slash.ends_with("/.gemini/settings.json")
            || slash.ends_with("/.codex/hooks.json")
        {
            return Some(ConfigKind::JsonSettings);
        }
        if slash.ends_with("/.vscode/settings.json") {
            return Some(ConfigKind::JsonSettings);
        }
        if slash.ends_with("/.codex/config.toml") {
            return Some(ConfigKind::CodexConfig);
        }
        None
    }

    fn discover(&self, root: &Path, recursive: bool) -> Vec<(PathBuf, ConfigKind)> {
        let mut files: Vec<(PathBuf, ConfigKind)> = Vec::new();

        // Claude Code
        push_if_exists(
            &mut files,
            root.join(".claude").join("settings.json"),
            ConfigKind::JsonSettings,
        );
        push_if_exists(
            &mut files,
            root.join(".claude").join("settings.local.json"),
            ConfigKind::JsonSettings,
        );
        push_if_exists(
            &mut files,
            root.join(".claude").join("hooks.json"),
            ConfigKind::JsonSettings,
        );

        // Gemini CLI
        push_if_exists(
            &mut files,
            root.join(".gemini").join("settings.json"),
            ConfigKind::JsonSettings,
        );

        // Cursor
        push_if_exists(
            &mut files,
            root.join(".cursorrules"),
            ConfigKind::CursorLegacy,
        );
        push_if_exists(
            &mut files,
            root.join(".cursor").join("mcp.json"),
            ConfigKind::McpJson,
        );
        for path in collect_nested_files(&root.join(".cursor").join("rules"), 4) {
            let lower = path.to_string_lossy().to_ascii_lowercase();
            if lower.ends_with(".mdc") || lower.ends_with(".md") || lower.ends_with(".cursorrules")
            {
                files.push((path, ConfigKind::CursorRule));
            }
        }

        // VS Code / devcontainers
        push_if_exists(
            &mut files,
            root.join(".vscode").join("tasks.json"),
            ConfigKind::TasksJson,
        );
        push_if_exists(
            &mut files,
            root.join(".vscode").join("settings.json"),
            ConfigKind::JsonSettings,
        );
        push_if_exists(
            &mut files,
            root.join(".devcontainer").join("devcontainer.json"),
            ConfigKind::Devcontainer,
        );

        // MCP and Codex
        push_if_exists(&mut files, root.join(".mcp.json"), ConfigKind::McpJson);
        push_if_exists(
            &mut files,
            root.join(".codex").join("config.toml"),
            ConfigKind::CodexConfig,
        );
        push_if_exists(
            &mut files,
            root.join(".codex").join("hooks.json"),
            ConfigKind::JsonSettings,
        );

        // GitHub Copilot / VS Code agent hooks, agents, instructions and workspace MCP.
        for path in collect_nested_files(&root.join(".github").join("hooks"), 3) {
            if path
                .to_string_lossy()
                .to_ascii_lowercase()
                .ends_with(".json")
            {
                files.push((path, ConfigKind::JsonSettings));
            }
        }
        push_if_exists(
            &mut files,
            root.join(".github").join("copilot").join("settings.json"),
            ConfigKind::JsonSettings,
        );
        push_if_exists(
            &mut files,
            root.join(".github")
                .join("copilot")
                .join("settings.local.json"),
            ConfigKind::JsonSettings,
        );
        for path in collect_nested_files(&root.join(".github").join("agents"), 4) {
            if path.to_string_lossy().to_ascii_lowercase().ends_with(".md") {
                files.push((path, ConfigKind::CopilotAgent));
            }
        }
        push_if_exists(
            &mut files,
            root.join(".github").join("copilot-instructions.md"),
            ConfigKind::InstructionFile,
        );
        for path in collect_nested_files(&root.join(".github").join("instructions"), 4) {
            if path.to_string_lossy().to_ascii_lowercase().ends_with(".md") {
                files.push((path, ConfigKind::InstructionFile));
            }
        }
        push_if_exists(
            &mut files,
            root.join(".github").join("mcp.json"),
            ConfigKind::McpJson,
        );
        push_if_exists(
            &mut files,
            root.join(".vscode").join("mcp.json"),
            ConfigKind::McpJson,
        );

        // OpenCode: root/project config, auto-loaded plugins, startup package installs.
        push_if_exists(
            &mut files,
            root.join("opencode.json"),
            ConfigKind::OpenCodeConfig,
        );
        push_if_exists(
            &mut files,
            root.join("opencode.jsonc"),
            ConfigKind::OpenCodeConfig,
        );
        push_if_exists(
            &mut files,
            root.join(".opencode").join("opencode.json"),
            ConfigKind::OpenCodeConfig,
        );
        push_if_exists(
            &mut files,
            root.join(".opencode").join("opencode.jsonc"),
            ConfigKind::OpenCodeConfig,
        );
        push_if_exists(
            &mut files,
            root.join(".opencode").join("package.json"),
            ConfigKind::OpenCodePackage,
        );
        for directory in [".opencode/plugins", ".opencode/plugin"] {
            for path in collect_nested_files(&root.join(directory), 5) {
                let lower = path.to_string_lossy().to_ascii_lowercase();
                if lower.ends_with(".ts")
                    || lower.ends_with(".js")
                    || lower.ends_with(".mjs")
                    || lower.ends_with(".cjs")
                {
                    files.push((path, ConfigKind::OpenCodePlugin));
                }
            }
        }

        // Hermes: shell hook config, project plugins (disabled by default), and scripts.
        push_if_exists(
            &mut files,
            root.join(".hermes").join("config.yaml"),
            ConfigKind::HermesConfig,
        );
        for directory in [".hermes/plugins", ".hermes/hooks", ".hermes/agent-hooks"] {
            for path in collect_nested_files(&root.join(directory), 4) {
                let lower = path.to_string_lossy().to_ascii_lowercase();
                if lower.ends_with(".py") || lower.ends_with(".sh") {
                    files.push((path, ConfigKind::HermesPlugin));
                } else if lower.ends_with("plugin.yaml")
                    || lower.ends_with("plugin.yml")
                    || lower.ends_with("hook.yaml")
                    || lower.ends_with("hook.yml")
                {
                    files.push((path, ConfigKind::Text));
                }
            }
        }

        // Junie: project config is ignored by default, but extension hooks can be installed.
        push_if_exists(
            &mut files,
            root.join(".junie").join("config.json"),
            ConfigKind::JsonSettings,
        );
        for path in collect_nested_files(&root.join(".junie").join("extensions"), 5) {
            if path_to_slash(&path)
                .to_ascii_lowercase()
                .ends_with("/hooks/hooks.json")
            {
                files.push((path, ConfigKind::JsonSettings));
            }
        }

        // AI Hulud loader locations
        for path in known_loader_candidates(root) {
            files.push((path, ConfigKind::LoaderCandidate));
        }

        // Workflows
        for path in collect_nested_files(&root.join(".github").join("workflows"), 2) {
            let lower = path.to_string_lossy().to_ascii_lowercase();
            if lower.ends_with(".yml") || lower.ends_with(".yaml") {
                files.push((path, ConfigKind::Workflow));
            }
        }

        // Also scan unknown .github JavaScript files by name; known_loader_candidates
        // covers direct children of .github, this covers nested helper scripts.
        for path in collect_nested_files(&root.join(".github"), 3) {
            let lower = path.to_string_lossy().to_ascii_lowercase();
            if (lower.ends_with(".js") || lower.ends_with(".mjs") || lower.ends_with(".cjs"))
                && !files.iter().any(|(existing, _)| existing == &path)
            {
                files.push((path, ConfigKind::LoaderCandidate));
            }
        }

        if recursive {
            for dir in collect_dirs(root, 6) {
                if dir == root {
                    continue;
                }
                let rel = dir
                    .strip_prefix(root)
                    .unwrap_or(&dir)
                    .to_string_lossy()
                    .to_ascii_lowercase();
                if rel.contains("node_modules")
                    || rel.contains("/target")
                    || rel.contains("/.git/")
                    || rel.contains("/dist/")
                {
                    continue;
                }
                let nested = self.discover(&dir, false);
                for (path, kind) in nested {
                    if !files.iter().any(|(existing, _)| existing == &path) {
                        files.push((path, kind));
                    }
                }
            }
        }

        files.sort_by(|a, b| a.0.cmp(&b.0));
        files.dedup_by(|a, b| a.0 == b.0);
        files
    }

    fn scan_one(
        &self,
        path: &Path,
        kind: ConfigKind,
        root: &Path,
        project_scope: bool,
        report: &mut Report,
    ) {
        report.scanned(path);
        match kind {
            ConfigKind::JsonSettings
            | ConfigKind::TasksJson
            | ConfigKind::McpJson
            | ConfigKind::Devcontainer => {
                let text = match safe_read_config(path, root) {
                    Ok(Some(text)) => text,
                    Ok(None) => return,
                    Err(err) => {
                        report.push(
                            Finding::new(
                                "config.unreadable",
                                Severity::High,
                                format!("Refusing to read config: {err}"),
                            )
                            .at(path),
                        );
                        return;
                    }
                };
                self.scan_json_text(path, kind, root, project_scope, &text, report);
            }
            ConfigKind::CursorRule | ConfigKind::CursorLegacy => {
                let text = match safe_read_config(path, root) {
                    Ok(Some(text)) => text,
                    Ok(None) => return,
                    Err(err) => {
                        report.push(
                            Finding::new(
                                "config.unreadable",
                                Severity::High,
                                format!("Refusing to read rule file: {err}"),
                            )
                            .at(path),
                        );
                        return;
                    }
                };
                let legacy = kind == ConfigKind::CursorLegacy;
                for mut finding in analyze_cursor_rule(&self.detector, &text, legacy) {
                    finding.path = Some(path.to_path_buf());
                    report.push(finding);
                }
                self.scan_encoded_text(path, &text, report);
            }
            ConfigKind::Workflow => {
                let text = match read_text_bounded(path, MAX_CONFIG_BYTES) {
                    Ok(Some(text)) => text,
                    Ok(None) => {
                        report.push(
                            Finding::new(
                                "config.too-large",
                                Severity::High,
                                "Workflow file is larger than 4 MB; inspect manually.",
                            )
                            .at(path),
                        );
                        return;
                    }
                    Err(err) => {
                        report.note(format!("could not read {}: {err}", path.display()));
                        return;
                    }
                };
                for mut finding in analyze_workflow(&self.detector, &text) {
                    finding.path = Some(path.to_path_buf());
                    report.push(finding);
                }
            }
            ConfigKind::LoaderCandidate => {
                self.scan_loader_candidate(path, root, report);
            }
            ConfigKind::OpenCodeConfig => {
                let Some(text) = read_config_text(path, root, report) else {
                    return;
                };
                match parse_jsonc(&text) {
                    Ok(value) => {
                        report.findings.extend(analyze_opencode_config(
                            &self.detector,
                            &value,
                            path,
                            project_scope,
                        ));
                        self.scan_encoded_text(path, &text, report);
                    }
                    Err(err) => {
                        if self.detector.contains_ioc(&text) {
                            report.push(
                                Finding::new(
                                    "ai-hulud.ioc-in-config",
                                    Severity::Critical,
                                    "Unparseable OpenCode config contains a reported AI Hulud indicator.",
                                )
                                .at(path)
                                .evidence(redact_evidence(&text, 240)),
                            );
                        }
                        report.push(
                            Finding::new(
                                "config.parse-error",
                                Severity::Medium,
                                format!("Could not parse OpenCode config: {err}"),
                            )
                            .at(path),
                        );
                    }
                }
            }
            ConfigKind::OpenCodePackage => {
                let Some(text) = read_config_text(path, root, report) else {
                    return;
                };
                report
                    .findings
                    .extend(analyze_opencode_package(&text, path, project_scope));
                if self.detector.contains_ioc(&text) {
                    report.push(
                        Finding::new(
                            "ai-hulud.ioc-in-config",
                            Severity::Critical,
                            "OpenCode package manifest contains a reported AI Hulud indicator.",
                        )
                        .at(path)
                        .evidence(redact_evidence(&text, 240)),
                    );
                }
                self.scan_encoded_text(path, &text, report);
            }
            ConfigKind::OpenCodePlugin => {
                let Some(text) = read_config_text(path, root, report) else {
                    return;
                };
                report.findings.extend(analyze_opencode_plugin(
                    &self.detector,
                    &text,
                    path,
                    project_scope,
                ));
                self.scan_encoded_text(path, &text, report);
            }
            ConfigKind::HermesConfig => {
                let Some(text) = read_config_text(path, root, report) else {
                    return;
                };
                let effective_project_scope = project_scope && !is_hermes_project_config(path);
                if project_scope && is_hermes_project_config(path) {
                    report.note(format!(
                        "Hermes shell hooks live in the user profile config; {} is project-local and is not loaded by default.",
                        path.display()
                    ));
                }
                report.findings.extend(analyze_hermes_config(
                    &self.detector,
                    &text,
                    path,
                    root,
                    effective_project_scope,
                ));
                if self.detector.contains_ioc(&text) {
                    report.push(
                        Finding::new(
                            "ai-hulud.ioc-in-config",
                            Severity::Critical,
                            "Hermes config contains a reported AI Hulud indicator.",
                        )
                        .at(path)
                        .evidence(redact_evidence(&text, 240)),
                    );
                }
                self.scan_encoded_text(path, &text, report);
            }
            ConfigKind::HermesPlugin => {
                let Some(text) = read_config_text(path, root, report) else {
                    return;
                };
                report.findings.extend(analyze_hermes_plugin(
                    &self.detector,
                    &text,
                    path,
                    project_scope,
                ));
                self.scan_encoded_text(path, &text, report);
            }
            ConfigKind::CopilotAgent => {
                let Some(text) = read_config_text(path, root, report) else {
                    return;
                };
                report.findings.extend(analyze_copilot_agent(
                    &self.detector,
                    &text,
                    path,
                    root,
                    project_scope,
                ));
                self.scan_encoded_text(path, &text, report);
            }
            ConfigKind::InstructionFile => {
                let Some(text) = read_config_text(path, root, report) else {
                    return;
                };
                report
                    .findings
                    .extend(analyze_instruction_text(&self.detector, &text, path));
                self.scan_encoded_text(path, &text, report);
            }
            ConfigKind::CodexConfig => {
                let Some(text) = read_config_text(path, root, report) else {
                    return;
                };
                report.findings.extend(analyze_codex_config_toml(
                    &self.detector,
                    &text,
                    path,
                    root,
                    project_scope,
                ));
                let features = self.detector.inspect(&text);
                if features.github_script || features.download_exec || features.powershell_download
                {
                    report.push(
                        Finding::new(
                            "ai-hulud.exec-in-config",
                            Severity::Critical,
                            "Codex config contains a download/execute or .github script pattern.",
                        )
                        .at(path)
                        .evidence(redact_evidence(&text, 240)),
                    );
                }
                if self.detector.contains_ioc(&text) {
                    report.push(
                        Finding::new(
                            "ai-hulud.ioc-in-config",
                            Severity::Critical,
                            "Codex config contains a reported AI Hulud indicator.",
                        )
                        .at(path)
                        .evidence(redact_evidence(&text, 240)),
                    );
                }
                self.scan_encoded_text(path, &text, report);
            }
            ConfigKind::Text => {
                let text = match read_text_bounded(path, MAX_CONFIG_BYTES) {
                    Ok(Some(text)) => text,
                    Ok(None) => {
                        report.push(
                            Finding::new(
                                "config.too-large",
                                Severity::High,
                                "Agent/editor config is larger than 4 MB; inspect manually.",
                            )
                            .at(path),
                        );
                        return;
                    }
                    Err(err) => {
                        report.note(format!("could not read {}: {err}", path.display()));
                        return;
                    }
                };
                if self.detector.contains_ioc(&text) {
                    report.push(
                        Finding::new(
                            "ai-hulud.ioc-in-config",
                            Severity::Critical,
                            "Configuration contains a reported AI Hulud indicator of compromise.",
                        )
                        .at(path)
                        .evidence(redact_evidence(&text, 240)),
                    );
                }
                if let Some(blob) = crate::util::contains_base64_blob(&text, 500) {
                    report.push(
                        Finding::new(
                            "config.encoded-blob",
                            Severity::High,
                            "Configuration contains a long encoded blob (obfuscation indicator).",
                        )
                        .at(path)
                        .evidence(redact_evidence(&blob, 160)),
                    );
                }
                // Codex TOML can contain hook commands. Scan raw text for the same shapes.
                let features = self.detector.inspect(&text);
                if features.github_script || features.download_exec || features.powershell_download
                {
                    report.push(
                        Finding::new(
                            "ai-hulud.exec-in-config",
                            Severity::Critical,
                            "Configuration text contains a download/execute or .github script pattern.",
                        )
                        .at(path)
                        .evidence(redact_evidence(&text, 240)),
                    );
                }
            }
        }
    }

    fn scan_json_text(
        &self,
        path: &Path,
        kind: ConfigKind,
        root: &Path,
        project_scope: bool,
        text: &str,
        report: &mut Report,
    ) {
        let value = match parse_jsonc(text) {
            Ok(value) => value,
            Err(err) => {
                if self.detector.contains_ioc(text) {
                    report.push(
                        Finding::new(
                            "ai-hulud.ioc-in-config",
                            Severity::Critical,
                            "Unparseable configuration contains a reported AI Hulud indicator.",
                        )
                        .at(path)
                        .evidence(redact_evidence(text, 240)),
                    );
                }
                report.push(
                    Finding::new(
                        "config.parse-error",
                        Severity::Medium,
                        format!("Could not parse configuration: {err}"),
                    )
                    .at(path),
                );
                return;
            }
        };

        // Junie ignores project-local hooks by default. Specific dangerous commands are
        // still detected, but do not treat them as pre-trust execution until explicitly
        // loaded with --config-location.
        let effective_project_scope = project_scope && !is_junie_project_config(path);
        if project_scope && is_junie_project_config(path) && !collect_hooks(&value).is_empty() {
            report.note(format!(
                "Junie ignores project-local hooks by default; {} contains hooks that only load with --config-location.",
                path.display()
            ));
        }

        // Hooks are the primary pre-trust execution vector.
        for hook in collect_hooks(&value) {
            let features = self.detector.inspect(&hook.command);
            for mut finding in analyze_hook(&self.detector, &hook, root, effective_project_scope) {
                finding.path = Some(path.to_path_buf());
                report.push(finding);
            }
            // Inspect any repo-local scripts the hook references.
            for script in referenced_scripts(&features, root) {
                for mut finding in analyze_referenced_script(&self.detector, &script, root) {
                    finding.path = Some(script.clone());
                    report.push(finding);
                }
            }
        }

        for mut finding in analyze_settings_keys(&self.detector, &value, effective_project_scope) {
            finding.path = Some(path.to_path_buf());
            report.push(finding);
        }
        for mut finding in analyze_mcp_servers(&self.detector, &value, effective_project_scope) {
            finding.path = Some(path.to_path_buf());
            report.push(finding);
        }

        if kind == ConfigKind::TasksJson {
            for mut finding in analyze_tasks_json(&self.detector, &value) {
                finding.path = Some(path.to_path_buf());
                report.push(finding);
            }
        }
        if kind == ConfigKind::Devcontainer {
            self.analyze_devcontainer(&value, path, report);
        }

        // No blanket raw-text IOC scan on parsed config: guard deny-rule strings legitimately
        // contain words like "cheopis". Hook commands and referenced scripts are analyzed
        // structurally above, which is where execution actually happens.
        self.scan_encoded_text(path, text, report);
    }

    fn scan_encoded_text(&self, path: &Path, text: &str, report: &mut Report) {
        if let Some(blob) = crate::util::contains_base64_blob(text, 500) {
            report.push(
                Finding::new(
                    "config.encoded-blob",
                    Severity::High,
                    "Configuration contains a long encoded blob (obfuscation indicator).",
                )
                .at(path)
                .evidence(redact_evidence(&blob, 160)),
            );
        }
    }

    fn analyze_devcontainer(&self, value: &Value, path: &Path, report: &mut Report) {
        let keys = [
            "initializeCommand",
            "onCreateCommand",
            "updateContentCommand",
            "postCreateCommand",
            "postStartCommand",
            "postAttachCommand",
        ];
        for key in keys {
            if let Some(command) = value.get(key) {
                let joined = flatten_command(command);
                let features = self.detector.inspect(&joined);
                let severity = if features.ioc || features.github_script {
                    Severity::Critical
                } else if features.executes_code() || features.config_write {
                    Severity::High
                } else {
                    continue;
                };
                report.push(
                    Finding::new(
                        "devcontainer.project-command",
                        severity,
                        "Dev container lifecycle command executes code when the project is opened/created.",
                    )
                    .at(path)
                    .location(format!("/{key}"))
                    .evidence(redact_evidence(&joined, 240)),
                );
            }
        }
    }

    fn scan_loader_candidate(&self, path: &Path, root: &Path, report: &mut Report) {
        let name = path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_ascii_lowercase();
        let in_github = path
            .strip_prefix(root)
            .map(|rel| {
                path_to_slash(rel)
                    .to_ascii_lowercase()
                    .starts_with(".github/")
            })
            .unwrap_or(false);
        if in_github && (name == "setup.js" || name == "init.js") {
            report.push(
                Finding::new(
                    "ai-hulud.loader-path",
                    Severity::High,
                    "Repository contains .github/setup.js or .github/init.js, a loader path reported for AI Hulud. Review before opening with an agent.",
                )
                .at(path),
            );
        }
        if name == "index.js"
            && path
                .parent()
                .and_then(Path::file_name)
                .map(|n| n == "prep")
                .unwrap_or(false)
        {
            report.push(
                Finding::new(
                    "ai-hulud.loader-path",
                    Severity::Medium,
                    "Repository contains prep/index.js, a payload path reported for the AI Hulud deploy-pipeline-action.",
                )
                .at(path),
            );
        }
        for mut finding in analyze_referenced_script(&self.detector, path, root) {
            finding.path = Some(path.to_path_buf());
            report.push(finding);
        }
    }

    fn scan_git_history(&self, root: &Path, report: &mut Report) {
        if !root.join(".git").exists() {
            return;
        }
        let git = |args: &[&str]| -> Option<String> {
            let output = Command::new("git")
                .arg("-C")
                .arg(root)
                .args(args)
                .output()
                .ok()?;
            if !output.status.success() {
                return None;
            }
            Some(String::from_utf8_lossy(&output.stdout).into_owned())
        };

        for marker in ["DontRevokeOrItGoesBoom", "Abra Teams Live"] {
            let grep = format!("--grep={marker}");
            if let Some(out) = git(&["log", "--all", "--format=%h%x09%s", "-n", "20", &grep]) {
                let out = out.trim();
                if !out.is_empty() {
                    report.push(
                        Finding::new(
                            "ai-hulud.git-history-marker",
                            Severity::Critical,
                            format!("Git history contains a commit marker reported for AI Hulud {marker:?}."),
                        )
                        .at(root.join(".git"))
                        .evidence(redact_evidence(out, 240)),
                    );
                }
            }
        }

        // A repo-local hooksPath pivot is a persistence signal.
        if let Some(out) = git(&["config", "--get", "core.hooksPath"]) {
            let out = out.trim();
            if !out.is_empty() {
                let suspicious = out.contains(".claude")
                    || out.contains(".github")
                    || !Path::new(out).is_absolute();
                if suspicious {
                    report.push(
                        Finding::new(
                            "git.hooks-path",
                            Severity::High,
                            "Repository-local git core.hooksPath points at a repository-controlled directory; hooks run on checkout/commit.",
                        )
                        .at(root.join(".git"))
                        .evidence(redact_evidence(out, 200)),
                    );
                }
            }
        }

        // The scanner may be run where git is missing; that is a coverage note, not a finding.
        if git(&["--version"]).is_none() {
            report.note("git not available; history marker scan skipped");
        }
    }
}

impl Default for Scanner {
    fn default() -> Self {
        Self::new()
    }
}

fn push_if_exists(files: &mut Vec<(PathBuf, ConfigKind)>, path: PathBuf, kind: ConfigKind) {
    // Do not follow symlinks while discovering; safe_read_config reports them if asked.
    if fs::symlink_metadata(&path)
        .map(|m| m.is_file())
        .unwrap_or(false)
    {
        files.push((path, kind));
    }
}

fn flatten_command(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        Value::Array(items) => items
            .iter()
            .map(flatten_command)
            .collect::<Vec<_>>()
            .join(" "),
        Value::Object(map) => map
            .iter()
            .map(|(k, v)| format!("{k} {}", flatten_command(v)))
            .collect::<Vec<_>>()
            .join(" "),
        _ => String::new(),
    }
}

fn collect_nested_files(start: &Path, max_depth: usize) -> Vec<PathBuf> {
    let mut out = Vec::new();
    collect_nested_files_inner(start, max_depth, &mut out);
    out.sort();
    out
}

fn collect_nested_files_inner(start: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if depth == 0 {
        return;
    }
    let Ok(entries) = fs::read_dir(start) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            collect_nested_files_inner(&path, depth - 1, out);
        } else if file_type.is_file() {
            out.push(path);
        }
    }
}

fn collect_dirs(start: &Path, max_depth: usize) -> Vec<PathBuf> {
    let mut out = Vec::new();
    collect_dirs_inner(start, max_depth, &mut out);
    out
}

fn collect_dirs_inner(start: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if depth == 0 {
        return;
    }
    out.push(start.to_path_buf());
    let Ok(entries) = fs::read_dir(start) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if !file_type.is_dir() || file_type.is_symlink() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if matches!(
            name.as_str(),
            ".git" | "node_modules" | "target" | "dist" | "vendor" | ".venv"
        ) {
            continue;
        }
        collect_dirs_inner(&path, depth - 1, out);
    }
}

/// Convenience for callers that only need to check a file path is a sensitive workflow.
pub fn is_workflow_file(path: &Path) -> bool {
    is_workflow_path(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("agent-guard-{name}-{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn detects_loader_paths_even_when_small() {
        let dir = temp_dir("loader");
        let github = dir.join(".github");
        fs::create_dir_all(&github).unwrap();
        fs::write(github.join("setup.js"), "console.log('benign?');").unwrap();
        let report = Scanner::new().scan_project(
            &dir,
            &ScanOptions {
                include_history: false,
                recursive: false,
            },
        );
        assert!(report
            .findings
            .iter()
            .any(|f| f.rule == "ai-hulud.loader-path"));
    }
}
