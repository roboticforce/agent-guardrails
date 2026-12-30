//! agent-guard: cross-platform guardrails for AI coding-agent configuration and tool execution.
//!
//! Modules:
//! - `policy`: command-string policy engine (PreToolUse Bash)
//! - `guard`: host-agnostic hook decisions (commands, credential reads, config writes)
//! - `scan`: project scanner for poisoned agent/editor configuration
//! - `install`: safe, validated installation of guard hooks
//! - `audit`: machine-level IOC and global-config audit

pub mod audit;
pub mod findings;
pub mod guard;
pub mod hooksense;
pub mod hostscan;
pub mod install;
pub mod install_hosts;
pub mod policy;
pub mod scan;
pub mod util;
