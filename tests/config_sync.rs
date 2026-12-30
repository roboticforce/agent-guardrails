//! Guard against the static Claude deny list and the embedded policy drifting apart.

use serde_json::Value;
use std::collections::HashSet;
use std::process::Command;

#[test]
fn claude_settings_contains_every_policy_deny_rule() {
    let policy: Value = serde_json::from_str(include_str!("../policies/guardrails.json")).unwrap();
    let settings: Value =
        serde_json::from_str(include_str!("../claude-code/settings.json")).unwrap();
    let policy_rules: HashSet<&str> = policy["claude"]["permissions_deny"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let settings_rules: HashSet<&str> = settings["permissions"]["deny"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    for rule in &policy_rules {
        assert!(
            settings_rules.contains(rule),
            "missing from claude-code/settings.json: {rule}"
        );
    }
    assert!(settings_rules.len() >= policy_rules.len());
}

#[test]
fn critical_campaign_guards_are_present() {
    let settings: Value =
        serde_json::from_str(include_str!("../claude-code/settings.json")).unwrap();
    let rules: HashSet<&str> = settings["permissions"]["deny"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    for expected in [
        "Read(~/.ssh/**)",
        "Read(~/.aws/**)",
        "Read(~/.claude.json)",
        "Read(**/.env)",
        "Bash(command:*node .github/*)",
        "Bash(command:*abra-cadabra*)",
        "Bash(command:*DontRevokeOrItGoesBoom*)",
        "Bash(command:*>.claude/settings.json*)",
        "Edit(./.claude/settings.json)",
        "Edit(~/.claude/settings.json)",
        "Read(~/Library/Keychains/**)",
    ] {
        assert!(
            rules.contains(expected),
            "missing expected deny rule: {expected}"
        );
    }
}

#[test]
fn renderer_output_matches_checked_in_settings() {
    let output = Command::new(env!("CARGO_BIN_EXE_agent-guard"))
        .arg("render-claude-settings")
        .output()
        .unwrap();
    assert!(output.status.success());
    let rendered: Value = serde_json::from_slice(&output.stdout).unwrap();
    let checked_in: Value =
        serde_json::from_str(include_str!("../claude-code/settings.json")).unwrap();
    assert_eq!(rendered, checked_in);
}
