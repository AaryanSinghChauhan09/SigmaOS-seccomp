//! SigmaOS seccomp — seccomp-bpf syscall filter profile management.
//!
//! Models seccomp filter profiles: default actions, per-syscall rules,
//! and argument-based filters. Profiles are data — actual BPF program
//! generation is delegated to the loader.

#![forbid(unsafe_code)]

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use thiserror::Error;

/// Errors that can occur in seccomp operations.
#[derive(Debug, Error)]
pub enum SeccompError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("Profile not found: {0}")]
    ProfileNotFound(String),
    #[error("Invalid profile: {0}")]
    InvalidProfile(String),
    #[error("Syscall not allowed by profile: {0}")]
    SyscallBlocked(u32),
}

/// Default action when no rule matches.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum DefaultAction {
    /// Allow the syscall.
    Allow,
    /// Kill the process.
    Kill,
    /// Kill the process's thread only.
    KillThread,
    /// Return EPERM to the caller.
    Errno(u16),
    /// Log and allow.
    LogAllow,
    /// Log and block.
    LogBlock,
}

impl DefaultAction {
    /// Returns a short description.
    pub fn as_str(&self) -> &str {
        match self {
            DefaultAction::Allow => "allow",
            DefaultAction::Kill => "kill",
            DefaultAction::KillThread => "kill-thread",
            DefaultAction::Errno(_) => "errno",
            DefaultAction::LogAllow => "log-allow",
            DefaultAction::LogBlock => "log-block",
        }
    }
}

/// Action taken when a syscall rule matches.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum RuleAction {
    /// Allow the syscall.
    Allow,
    /// Block the syscall.
    Block,
    /// Return an errno to the caller.
    Errno(u16),
    /// Apply a user notification (SECCOMP_RET_USER_NOTIF).
    UserNotif,
}

/// Argument-based match condition for a syscall rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArgMatch {
    /// Argument index (0-5 for x86_64).
    pub arg_index: u8,
    /// Comparison operator.
    pub op: ArgOp,
    /// Value to compare against.
    pub value: u64,
    /// Value width in bytes.
    pub value_size: u8,
}

/// Argument comparison operators.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum ArgOp {
    /// Equal.
    Eq,
    /// Not equal.
    Ne,
    /// Greater than.
    Gt,
    /// Greater or equal.
    Ge,
    /// Less than.
    Lt,
    /// Less or equal.
    Le,
    /// Masked equal: (arg & datum) == value.
    MaskedEq { mask: u64 },
}

/// A seccomp rule for a specific syscall.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyscallRule {
    /// Syscall number (architecture-specific).
    pub syscall_nr: u32,
    /// Action when matched.
    pub action: RuleAction,
    /// Optional argument matches (all must hold).
    pub arg_matches: Vec<ArgMatch>,
}

/// A seccomp filter profile.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeccompProfile {
    /// Unique profile name.
    pub name: String,
    /// Human-readable description.
    pub description: String,
    /// Target architecture (e.g. "x86_64", "aarch64").
    pub arch: String,
    /// Default action when no rule matches.
    pub default_action: DefaultAction,
    /// Per-syscall rules.
    pub rules: Vec<SyscallRule>,
    /// Whether the profile is enabled.
    pub enabled: bool,
    /// When the profile was created.
    pub created_at: DateTime<Utc>,
    /// When the profile was last modified.
    pub updated_at: DateTime<Utc>,
}

impl SeccompProfile {
    /// Creates a new profile.
    pub fn new(
        name: String,
        arch: String,
        default_action: DefaultAction,
    ) -> Result<Self, SeccompError> {
        if name.is_empty() || arch.is_empty() {
            return Err(SeccompError::InvalidProfile(
                "name and arch required".into(),
            ));
        }
        let now = Utc::now();
        Ok(Self {
            name,
            description: String::new(),
            arch,
            default_action,
            rules: Vec::new(),
            enabled: true,
            created_at: now,
            updated_at: now,
        })
    }

    /// Adds a syscall rule.
    pub fn add_rule(&mut self, rule: SyscallRule) {
        self.rules.push(rule);
        self.updated_at = Utc::now();
    }

    /// Removes rules for a syscall number.
    pub fn remove_syscall(&mut self, nr: u32) -> usize {
        let before = self.rules.len();
        self.rules.retain(|r| r.syscall_nr != nr);
        let removed = before - self.rules.len();
        if removed > 0 {
            self.updated_at = Utc::now();
        }
        removed
    }

    /// Evaluates a syscall against the profile.
    /// Returns the action that would be taken.
    pub fn evaluate(&self, syscall_nr: u32, args: &[u64]) -> RuleAction {
        // Check explicit rules first
        for rule in &self.rules {
            if rule.syscall_nr != syscall_nr {
                continue;
            }
            // Check arg matches
            let all_match = rule.arg_matches.iter().all(|m| {
                let arg_val = args.get(m.arg_index as usize).copied().unwrap_or(0);
                match &m.op {
                    ArgOp::Eq => arg_val == m.value,
                    ArgOp::Ne => arg_val != m.value,
                    ArgOp::Gt => arg_val > m.value,
                    ArgOp::Ge => arg_val >= m.value,
                    ArgOp::Lt => arg_val < m.value,
                    ArgOp::Le => arg_val <= m.value,
                    ArgOp::MaskedEq { mask } => (arg_val & mask) == m.value,
                }
            });
            if all_match {
                return rule.action.clone();
            }
        }
        // Fall through to default action
        match &self.default_action {
            DefaultAction::Allow | DefaultAction::LogAllow => RuleAction::Allow,
            DefaultAction::Kill | DefaultAction::KillThread => RuleAction::Block,
            DefaultAction::Errno(code) => RuleAction::Errno(*code),
            DefaultAction::LogBlock => RuleAction::Block,
        }
    }

    /// Returns true if a syscall would be allowed.
    pub fn allows(&self, syscall_nr: u32, args: &[u64]) -> bool {
        matches!(self.evaluate(syscall_nr, args), RuleAction::Allow)
    }
}

/// A record of a process that has a filter applied.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilteredProcess {
    /// Process ID.
    pub pid: u32,
    /// Profile applied.
    pub profile: String,
    /// When the filter was applied.
    pub applied_at: DateTime<Utc>,
}

/// Seccomp manager state.
pub struct SeccompManager {
    /// Profiles keyed by name.
    pub profiles: HashMap<String, SeccompProfile>,
    /// Processes with filters applied.
    pub processes: Vec<FilteredProcess>,
    /// Whether the manager is enabled.
    pub enabled: bool,
    /// State file path.
    pub state_path: PathBuf,
}

impl SeccompManager {
    /// Creates a new manager, loading state if present.
    pub fn new(state_path: PathBuf) -> Result<Self, SeccompError> {
        let mut profiles = HashMap::new();
        let mut processes = Vec::new();
        let mut enabled = true;

        if state_path.exists() {
            #[derive(Deserialize)]
            struct Persist {
                profiles: Vec<SeccompProfile>,
                processes: Vec<FilteredProcess>,
                enabled: bool,
            }
            let content = fs::read_to_string(&state_path)?;
            if let Ok(p) = serde_json::from_str::<Persist>(&content) {
                for prof in p.profiles {
                    profiles.insert(prof.name.clone(), prof);
                }
                processes = p.processes;
                enabled = p.enabled;
            }
        }

        Ok(Self {
            profiles,
            processes,
            enabled,
            state_path,
        })
    }

    /// Persists state to disk.
    pub fn save(&self) -> Result<(), SeccompError> {
        #[derive(Serialize)]
        struct Persist<'a> {
            profiles: Vec<&'a SeccompProfile>,
            processes: &'a [FilteredProcess],
            enabled: bool,
        }
        if let Some(parent) = self.state_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let p = Persist {
            profiles: self.profiles.values().collect(),
            processes: &self.processes,
            enabled: self.enabled,
        };
        fs::write(&self.state_path, serde_json::to_string_pretty(&p)?)?;
        Ok(())
    }

    /// Adds or updates a profile.
    pub fn add_profile(&mut self, profile: SeccompProfile) -> Result<(), SeccompError> {
        self.profiles.insert(profile.name.clone(), profile);
        Ok(())
    }

    /// Removes a profile.
    pub fn remove_profile(&mut self, name: &str) -> bool {
        self.profiles.remove(name).is_some()
    }

    /// Gets a profile.
    pub fn get_profile(&self, name: &str) -> Option<&SeccompProfile> {
        self.profiles.get(name)
    }

    /// Gets a mutable profile.
    pub fn get_profile_mut(&mut self, name: &str) -> Option<&mut SeccompProfile> {
        self.profiles.get_mut(name)
    }

    /// Lists all profiles.
    pub fn list_profiles(&self) -> Vec<&SeccompProfile> {
        self.profiles.values().collect()
    }

    /// Records that a filter was applied to a process.
    pub fn record_filter(&mut self, pid: u32, profile: &str) {
        self.processes.push(FilteredProcess {
            pid,
            profile: profile.to_string(),
            applied_at: Utc::now(),
        });
    }

    /// Removes filter records for a PID.
    pub fn clear_pid(&mut self, pid: u32) {
        self.processes.retain(|p| p.pid != pid);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn profile() -> SeccompProfile {
        SeccompProfile::new(
            "default".to_string(),
            "x86_64".to_string(),
            DefaultAction::Errno(1), // EPERM
        )
        .unwrap()
    }

    #[test]
    fn test_profile_creation() {
        let p = profile();
        assert_eq!(p.name, "default");
        assert_eq!(p.arch, "x86_64");
        assert_eq!(p.default_action, DefaultAction::Errno(1));
        assert!(p.enabled);
    }

    #[test]
    fn test_profile_validation() {
        assert!(
            SeccompProfile::new("".to_string(), "x86_64".to_string(), DefaultAction::Allow)
                .is_err()
        );
        assert!(
            SeccompProfile::new("n".to_string(), "".to_string(), DefaultAction::Allow).is_err()
        );
    }

    #[test]
    fn test_allow_rule() {
        let mut p = profile();
        p.add_rule(SyscallRule {
            syscall_nr: 59, // execve
            action: RuleAction::Allow,
            arg_matches: vec![],
        });
        assert!(p.allows(59, &[]));
        assert!(!p.allows(999, &[])); // not in rules, default is errno
    }

    #[test]
    fn test_errno_default() {
        let p = profile();
        match p.evaluate(12345, &[]) {
            RuleAction::Errno(code) => assert_eq!(code, 1),
            _ => panic!("expected errno"),
        }
    }

    #[test]
    fn test_arg_matching() {
        let mut p = profile();
        p.add_rule(SyscallRule {
            syscall_nr: 257, // openat
            action: RuleAction::Allow,
            arg_matches: vec![ArgMatch {
                arg_index: 1,
                op: ArgOp::MaskedEq { mask: 0o777 },
                value: 0o644,
                value_size: 4,
            }],
        });
        // arg1 = flags; test masked match on arg index 1
        assert!(p.allows(257, &[0, 0o644, 0, 0, 0, 0]));
        assert!(!p.allows(257, &[0, 0o777, 0, 0, 0, 0]));
    }

    #[test]
    fn test_errno_rule() {
        let mut p = profile();
        p.add_rule(SyscallRule {
            syscall_nr: 42,
            action: RuleAction::Errno(38), // ENOSYS
            arg_matches: vec![],
        });
        match p.evaluate(42, &[]) {
            RuleAction::Errno(code) => assert_eq!(code, 38),
            _ => panic!("expected errno"),
        }
    }

    #[test]
    fn test_remove_syscall() {
        let mut p = profile();
        p.add_rule(SyscallRule {
            syscall_nr: 1,
            action: RuleAction::Allow,
            arg_matches: vec![],
        });
        p.add_rule(SyscallRule {
            syscall_nr: 2,
            action: RuleAction::Allow,
            arg_matches: vec![],
        });
        assert_eq!(p.remove_syscall(1), 1);
        assert_eq!(p.rules.len(), 1);
        assert_eq!(p.remove_syscall(999), 0);
    }

    #[test]
    fn test_manager_profiles() {
        let temp_dir = tempdir().unwrap();
        let path = temp_dir.path().join("seccomp.json");
        let mut mgr = SeccompManager::new(path).unwrap();
        mgr.add_profile(profile()).unwrap();
        mgr.add_profile(
            SeccompProfile::new(
                "strict".to_string(),
                "x86_64".to_string(),
                DefaultAction::Kill,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(mgr.list_profiles().len(), 2);
        assert!(mgr.get_profile("default").is_some());
    }

    #[test]
    fn test_process_tracking() {
        let temp_dir = tempdir().unwrap();
        let path = temp_dir.path().join("seccomp.json");
        let mut mgr = SeccompManager::new(path).unwrap();
        mgr.record_filter(100, "default");
        mgr.record_filter(200, "strict");
        assert_eq!(mgr.processes.len(), 2);
        mgr.clear_pid(100);
        assert_eq!(mgr.processes.len(), 1);
    }

    #[test]
    fn test_persistence() {
        let temp_dir = tempdir().unwrap();
        let path = temp_dir.path().join("seccomp.json");
        let mut mgr = SeccompManager::new(path.clone()).unwrap();
        mgr.add_profile(profile()).unwrap();
        mgr.save().unwrap();

        let loaded = SeccompManager::new(path).unwrap();
        assert_eq!(loaded.profiles.len(), 1);
    }

    #[test]
    fn test_multiple_rules_same_syscall() {
        let mut p = profile();
        // First matching rule wins
        p.add_rule(SyscallRule {
            syscall_nr: 10,
            action: RuleAction::Allow,
            arg_matches: vec![ArgMatch {
                arg_index: 0,
                op: ArgOp::Eq,
                value: 5,
                value_size: 8,
            }],
        });
        p.add_rule(SyscallRule {
            syscall_nr: 10,
            action: RuleAction::Errno(1),
            arg_matches: vec![],
        });
        assert!(p.allows(10, &[5, 0, 0, 0, 0, 0]));
        match p.evaluate(10, &[6, 0, 0, 0, 0, 0]) {
            RuleAction::Errno(_) => {}
            _ => panic!("expected errno"),
        }
    }

    #[test]
    fn test_default_action_kill() {
        let p = SeccompProfile::new(
            "kill".to_string(),
            "x86_64".to_string(),
            DefaultAction::Kill,
        )
        .unwrap();
        assert!(!p.allows(1, &[]));
    }
}
