//! # cipher-tools
//!
//! The tools CIPHER can actually run, and the boundary each one is confined to.
//!
//! Every tool here obeys three rules that together are the reason a model can be allowed to
//! drive them:
//!
//! 1. **Confinement.** Paths go through [`workspace::Workspace::resolve`]; there is no way to
//!    address a file outside the project.
//! 2. **Declared appetite.** A tool states in its [`ToolSpec`](cipher_core::tool::ToolSpec)
//!    which kinds of protected value it may ever have re-hydrated. Most declare none, and a
//!    tool that declares none can never be handed a secret whatever a model asks for.
//! 3. **Real values, late.** Tools receive real values, because a tool that cannot see a real
//!    value cannot do anything useful. They receive them *after* the gate, and their output is
//!    re-protected before a model sees it.
//!
//! [`default_set`] assembles the read-mostly registry suitable for an unattended run.

pub mod fs;
pub mod git;
pub mod sandbox;
pub mod search;
pub mod terminal;
pub mod workspace;

use cipher_core::audit::Risk;
use cipher_core::secrets::Custom;
use cipher_core::tool::{Registry, Tool};

pub use workspace::{Escape, Workspace};

/// How the owner has configured the toolset. Comes from `.cipher/config.yaml`; every field
/// has a default that is safe to run unattended against.
#[derive(Clone, Debug)]
pub struct ToolConfig {
    /// The worst risk `run_command` may run without refusing.
    pub ceiling: Risk,
    pub timeout_secs: u64,
    /// Tools the owner has switched off entirely, by name.
    pub disabled: Vec<String>,
    /// Owner-declared secret shapes, applied by the pre-commit scan.
    pub patterns: Vec<Custom>,
    /// When set, `run_command` runs every command in this sandbox (see [`sandbox`]).
    pub sandbox: Option<sandbox::Sandbox>,
}

impl Default for ToolConfig {
    fn default() -> Self {
        Self { ceiling: Risk::Medium, timeout_secs: 120, disabled: Vec::new(), patterns: Vec::new(), sandbox: None }
    }
}

/// The standard developer toolset with default configuration and the given shell ceiling.
///
/// A ceiling of [`Risk::Medium`] lets the agent build and test the project but not push,
/// install or delete.
pub fn default_set(ws: Workspace, ceiling: Risk) -> Registry {
    configured_set(ws, &ToolConfig { ceiling, ..ToolConfig::default() })
}

/// The standard developer toolset, as the owner configured it.
pub fn configured_set(ws: Workspace, config: &ToolConfig) -> Registry {
    let all: Vec<Box<dyn Tool>> = vec![
        Box::new(fs::ReadFile::new(ws.clone())),
        Box::new(fs::WriteFile::new(ws.clone())),
        Box::new(fs::EditFile::new(ws.clone())),
        Box::new(fs::ListDirectory::new(ws.clone())),
        Box::new(search::SearchCode::new(ws.clone())),
        Box::new(search::SearchFiles::new(ws.clone())),
        Box::new(git::GitRead::status(ws.clone())),
        Box::new(git::GitRead::diff(ws.clone())),
        Box::new(git::GitRead::log(ws.clone())),
        Box::new(git::GitAdd::new(ws.clone())),
        Box::new(git::GitCommit::new(ws.clone(), config.patterns.clone())),
        Box::new(
            terminal::RunCommand::new(ws)
                .ceiling(config.ceiling)
                .timeout(config.timeout_secs)
                .sandbox(config.sandbox.clone()),
        ),
    ];
    let mut registry = Registry::new();
    for tool in all {
        if !config.disabled.contains(&tool.spec().name) {
            registry.register(tool);
        }
    }
    registry
}

/// A registry with nothing that can change the project — for inspecting a repository you do
/// not want touched, and for the demo.
pub fn read_only_set(ws: Workspace) -> Registry {
    Registry::new()
        .with(Box::new(fs::ReadFile::new(ws.clone())))
        .with(Box::new(fs::ListDirectory::new(ws.clone())))
        .with(Box::new(search::SearchCode::new(ws.clone())))
        .with(Box::new(search::SearchFiles::new(ws.clone())))
        .with(Box::new(git::GitRead::status(ws.clone())))
        .with(Box::new(git::GitRead::diff(ws.clone())))
        .with(Box::new(git::GitRead::log(ws)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use cipher_core::context_ir::EntityKind;

    fn workspace() -> (tempfile::TempDir, Workspace) {
        let dir = tempfile::tempdir().unwrap();
        let ws = Workspace::new(dir.path()).unwrap();
        (dir, ws)
    }

    #[test]
    fn the_default_set_registers_every_tool_once() {
        let (_g, ws) = workspace();
        let registry = default_set(ws, Risk::Medium);
        assert_eq!(registry.len(), 12);
        assert!(registry.get("read_file").is_some());
        assert!(registry.get("run_command").is_some());
    }

    #[test]
    fn a_disabled_tool_is_not_registered_at_all() {
        let (_g, ws) = workspace();
        let config = ToolConfig {
            disabled: vec!["run_command".into(), "git_commit".into()],
            ..ToolConfig::default()
        };
        let registry = configured_set(ws, &config);
        assert!(registry.get("run_command").is_none());
        assert!(registry.get("git_commit").is_none());
        assert!(registry.get("read_file").is_some());
    }

    #[test]
    fn committing_always_asks_the_owner() {
        let (_g, ws) = workspace();
        let registry = default_set(ws, Risk::Medium);
        assert!(registry.get("git_commit").unwrap().spec().requires_confirmation);
    }

    #[test]
    fn nothing_in_the_read_only_set_can_change_the_project() {
        let (_g, ws) = workspace();
        let registry = read_only_set(ws);
        for spec in registry.specs() {
            assert!(
                spec.risk <= Risk::Safe,
                "{} is {} in a read-only set",
                spec.name,
                spec.risk
            );
            assert!(spec.may_resolve.is_empty(), "{} may resolve values", spec.name);
        }
    }

    #[test]
    fn only_the_file_writers_may_ever_resolve_a_credential() {
        let (_g, ws) = workspace();
        let registry = default_set(ws, Risk::Medium);
        let permitted: Vec<String> = registry
            .specs()
            .into_iter()
            .filter(|s| s.may_resolve.contains(&EntityKind::Credential))
            .map(|s| s.name)
            .collect();
        assert_eq!(permitted, vec!["edit_file".to_string(), "write_file".to_string()]);
    }
}
