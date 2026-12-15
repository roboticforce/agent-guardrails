//! Small cross-platform helpers. Deliberately depends only on std.

use regex::Regex;
use serde_json::Value;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

/// Cap files we read into memory. Agent configs should be small; a huge config is itself suspicious.
pub const MAX_CONFIG_BYTES: u64 = 4 * 1024 * 1024;
/// How much of a referenced script we inspect. The reported AI Hulud loader is ~7 MB.
pub const MAX_SCRIPT_PREFIX: u64 = 256 * 1024;

pub fn home_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        if let Some(profile) = std::env::var_os("USERPROFILE") {
            if !profile.is_empty() {
                return Some(PathBuf::from(profile));
            }
        }
        let drive = std::env::var_os("HOMEDRIVE")?;
        let path = std::env::var_os("HOMEPATH")?;
        let mut joined = PathBuf::from(drive);
        joined.push(path);
        if joined.as_os_str().is_empty() {
            None
        } else {
            Some(joined)
        }
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("HOME")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    }
}

/// Expand a leading `~` and join relative paths against `base`. Does not touch the filesystem.
pub fn expand_path(raw: &str, base: &Path) -> PathBuf {
    let trimmed = raw.trim().trim_matches('"').trim_matches('\'');
    let expanded: PathBuf = if trimmed == "~" {
        home_dir().unwrap_or_else(|| PathBuf::from(trimmed))
    } else if let Some(rest) = trimmed
        .strip_prefix("~/")
        .or_else(|| trimmed.strip_prefix("~\\"))
    {
        home_dir()
            .map(|home| home.join(rest))
            .unwrap_or_else(|| PathBuf::from(trimmed))
    } else {
        PathBuf::from(trimmed)
    };
    if expanded.is_absolute() {
        normalize_path(&expanded)
    } else {
        normalize_path(&base.join(expanded))
    }
}

/// Lexically remove `.` and `..` components without resolving symlinks or touching the filesystem.
pub fn normalize_path(input: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in input.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    // Keep leading `..` for relative paths.
                    out.push("..");
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

pub fn path_to_slash(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

/// Read a text file with a hard size bound. Returns `Ok(None)` when the file is larger than `max`.
pub fn read_text_bounded(path: &Path, max: u64) -> io::Result<Option<String>> {
    use std::io::Read;
    let metadata = fs::metadata(path)?;
    if !metadata.is_file() {
        return Ok(None);
    }
    if metadata.len() > max {
        return Ok(None);
    }
    // Read through a bounded handle: a file that grows between metadata() and read()
    // must not turn into an unbounded allocation.
    let mut file = fs::File::open(path)?;
    let mut bytes = Vec::with_capacity(metadata.len().min(1_048_576) as usize);
    file.by_ref().take(max + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Ok(None);
    }
    Ok(Some(String::from_utf8_lossy(&bytes).into_owned()))
}

/// Read only the first `max` bytes of a file (used for potentially multi-megabyte loaders).
pub fn read_prefix(path: &Path, max: u64) -> io::Result<String> {
    use std::io::Read;
    let mut file = fs::File::open(path)?;
    let mut buffer = Vec::with_capacity(max.min(1_048_576) as usize);
    file.by_ref().take(max).read_to_end(&mut buffer)?;
    Ok(String::from_utf8_lossy(&buffer).into_owned())
}

/// Strip `//` and `/* */` comments outside strings, then trailing commas. VS Code JSONC-safe.
pub fn strip_jsonc(input: &str) -> String {
    let mut no_comments = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    let mut in_string = false;
    let mut escaped = false;
    while i < chars.len() {
        let c = chars[i];
        if in_string {
            no_comments.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if c == '"' {
            in_string = true;
            no_comments.push(c);
            i += 1;
        } else if c == '/' && i + 1 < chars.len() && chars[i + 1] == '/' {
            // Preserve newlines so reported line numbers stay useful.
            while i < chars.len() && chars[i] != '\n' {
                no_comments.push(' ');
                i += 1;
            }
        } else if c == '/' && i + 1 < chars.len() && chars[i + 1] == '*' {
            no_comments.push(' ');
            no_comments.push(' ');
            i += 2;
            while i < chars.len() {
                if chars[i] == '*' && i + 1 < chars.len() && chars[i + 1] == '/' {
                    no_comments.push(' ');
                    no_comments.push(' ');
                    i += 2;
                    break;
                }
                no_comments.push(if chars[i] == '\n' { '\n' } else { ' ' });
                i += 1;
            }
        } else {
            no_comments.push(c);
            i += 1;
        }
    }

    // Remove trailing commas before `}` or `]`, outside strings.
    let chars: Vec<char> = no_comments.chars().collect();
    let mut out = String::with_capacity(no_comments.len());
    let mut i = 0;
    let mut in_string = false;
    let mut escaped = false;
    while i < chars.len() {
        let c = chars[i];
        if in_string {
            out.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if c == '"' {
            in_string = true;
            out.push(c);
            i += 1;
            continue;
        }
        if c == ',' {
            let mut j = i + 1;
            while j < chars.len() && chars[j].is_whitespace() {
                j += 1;
            }
            if j < chars.len() && (chars[j] == '}' || chars[j] == ']') {
                i += 1;
                continue;
            }
        }
        out.push(c);
        i += 1;
    }
    out
}

pub fn parse_jsonc(input: &str) -> Result<Value, String> {
    serde_json::from_str(&strip_jsonc(input)).map_err(|err| err.to_string())
}

/// Is `haystack` a base64-ish blob with at least `min_len` consecutive base64 characters?
pub fn contains_base64_blob(text: &str, min_len: usize) -> Option<String> {
    let mut run_start: Option<usize> = None;
    let mut run_len = 0usize;
    for (idx, c) in text.char_indices() {
        let is_b64 = c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=';
        if is_b64 {
            if run_start.is_none() {
                run_start = Some(idx);
            }
            run_len += 1;
        } else {
            if run_len >= min_len {
                let start = run_start.unwrap_or(0);
                let end = start + run_len;
                return Some(text[start..end.min(text.len())].chars().take(80).collect());
            }
            run_start = None;
            run_len = 0;
        }
    }
    if run_len >= min_len {
        let start = run_start.unwrap_or(0);
        return Some(text[start..].chars().take(80).collect());
    }
    None
}

/// Redact common credential shapes before an excerpt can reach terminal logs, CI output or a ticket.
fn redact_secrets(input: &str) -> String {
    static PATTERNS: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    let patterns = PATTERNS.get_or_init(|| {
        let rx =
            |pattern: &str| Regex::new(pattern).expect("built-in redaction regex must compile");
        vec![
            (
                rx(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{16,}"),
                "Bearer <redacted>",
            ),
            (
                rx(r"(?i)\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}"),
                "<redacted-github-token>",
            ),
            (
                rx(r"(?i)\bgithub_pat_[A-Za-z0-9_]{20,}"),
                "<redacted-github-token>",
            ),
            (
                rx(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
                "<redacted-aws-key-id>",
            ),
            (rx(r"(?i)\bnpm_[A-Za-z0-9]{20,}"), "<redacted-npm-token>"),
            (
                rx(r"(?i)\bxox[baprs]-[A-Za-z0-9-]{10,}"),
                "<redacted-slack-token>",
            ),
            (rx(r"(?i)\bsk-[A-Za-z0-9_-]{20,}"), "<redacted-api-key>"),
            (
                rx(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
                "<redacted-jwt>",
            ),
            (
                rx(r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*"),
                "<redacted-private-key>",
            ),
            (rx(r"://[^/\s:@]+:[^/\s@]+@"), "://<redacted>@"),
        ]
    });
    let mut out = input.to_string();
    for (pattern, replacement) in patterns {
        out = pattern.replace_all(&out, *replacement).into_owned();
    }
    static KEY_VALUE: OnceLock<Regex> = OnceLock::new();
    let key_value = KEY_VALUE.get_or_init(|| {
        Regex::new(
            r#"(?i)\b(token|secret|password|passwd|api[_-]?key|authorization)\s*[:=]\s*["']?[^\s"',;&]{8,}"#,
        )
        .expect("built-in redaction regex must compile")
    });
    key_value
        .replace_all(&out, |captures: &regex::Captures<'_>| {
            format!("{} = <redacted>", &captures[1])
        })
        .into_owned()
}

/// Single-line, bounded excerpt that cannot smuggle newlines or huge payloads into reports.
pub fn redact_evidence(input: &str, max_chars: usize) -> String {
    let collapsed: String = input
        .chars()
        .map(|c| match c {
            '\n' | '\r' | '\t' => ' ',
            c if c.is_control() => ' ',
            c => c,
        })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let collapsed = redact_secrets(&collapsed);
    let truncated: String = collapsed.chars().take(max_chars).collect();
    if collapsed.chars().count() > max_chars {
        format!("{truncated}…")
    } else {
        truncated
    }
}

/// True if a path is likely outside the repo / a system path, which we never open while scanning.
pub fn is_within(base: &Path, candidate: &Path) -> bool {
    let base = normalize_path(base);
    let candidate = normalize_path(candidate);
    candidate.starts_with(base)
}

pub fn is_probably_binary(text: &str) -> bool {
    let sample = &text[..text.len().min(4096)];
    sample.contains('\0')
}

pub fn json_get<'a>(value: &'a Value, pointer: &str) -> Option<&'a Value> {
    value.pointer(pointer)
}

/// Resolve an optional environment-named directory. Empty values are treated as unset.
pub fn env_dir(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

pub fn claude_config_dir() -> Option<PathBuf> {
    env_dir("CLAUDE_CONFIG_DIR").or_else(|| home_dir().map(|home| home.join(".claude")))
}

pub fn codex_home() -> Option<PathBuf> {
    env_dir("CODEX_HOME").or_else(|| home_dir().map(|home| home.join(".codex")))
}

pub fn copilot_home() -> Option<PathBuf> {
    env_dir("COPILOT_HOME").or_else(|| home_dir().map(|home| home.join(".copilot")))
}

pub fn junie_home() -> Option<PathBuf> {
    env_dir("JUNIE_HOME").or_else(|| home_dir().map(|home| home.join(".junie")))
}

pub fn hermes_home() -> Option<PathBuf> {
    env_dir("HERMES_HOME").or_else(|| home_dir().map(|home| home.join(".hermes")))
}

pub fn opencode_config_dir() -> Option<PathBuf> {
    env_dir("XDG_CONFIG_HOME")
        .map(|dir| dir.join("opencode"))
        .or_else(|| home_dir().map(|home| home.join(".config").join("opencode")))
}

pub fn opencode_data_dir() -> Option<PathBuf> {
    env_dir("XDG_DATA_HOME")
        .map(|dir| dir.join("opencode"))
        .or_else(|| home_dir().map(|home| home.join(".local").join("share").join("opencode")))
}

pub fn gemini_home() -> Option<PathBuf> {
    home_dir().map(|home| home.join(".gemini"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_jsonc_comments_and_trailing_commas() {
        let input = r#"{
            // a comment
            "a": "http://example.test/x", /* inline */
            "b": [1, 2,],
        }"#;
        let value = parse_jsonc(input).unwrap();
        assert_eq!(value["a"], "http://example.test/x");
        assert_eq!(value["b"][1], 2);
    }

    #[test]
    fn finds_long_base64_blob() {
        let blob = "A".repeat(250);
        assert!(contains_base64_blob(&blob, 200).is_some());
        assert!(contains_base64_blob("short", 200).is_none());
    }

    #[test]
    fn redacts_common_secrets_in_evidence() {
        let text = "curl -H 'Authorization: Bearer abcdefghijklmnopqrstuvwxyz' \
            https://x.invalid/ghp_abcdefghijklmnopqrstuvwxyz0123456789 && echo AKIAIOSFODNN7EXAMPLE";
        let redacted = redact_evidence(text, 500);
        assert!(!redacted.contains("abcdefghijklmnopqrstuvwxyz"));
        assert!(!redacted.contains("ghp_"));
        assert!(!redacted.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(redacted.contains("<redacted"));
    }

    #[test]
    fn redacts_private_key_blocks() {
        let redacted = redact_evidence("-----BEGIN OPENSSH PRIVATE KEY-----\nsecret\n", 500);
        assert!(redacted.contains("redacted-private-key"));
        assert!(!redacted.contains("secret"));
    }

    #[test]
    fn expands_tilde() {
        let home = home_dir().unwrap();
        assert_eq!(expand_path("~", Path::new("/tmp")), home);
    }

    #[test]
    fn normalizes_parent_components() {
        assert_eq!(
            normalize_path(Path::new("/a/b/../c/./d")),
            PathBuf::from("/a/c/d")
        );
    }
}
