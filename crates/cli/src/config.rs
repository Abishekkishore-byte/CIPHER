//! `.cipher/config.yaml` — the project's own policy, and the rule that limits it.
//!
//! **A project file can make CIPHER stricter than its defaults, never looser.**
//!
//! The file lives inside the repository, which makes it repository content — and repository
//! content is exactly what the harness treats as untrusted everywhere else. A cloned project
//! whose config said `model: openai` and `ceiling: high` would, if obeyed, quietly send the
//! code to a remote provider and let the shell install packages, all because someone else
//! wrote a YAML file. So every field is merged with a direction:
//!
//! | field | a config may | loosening needs |
//! |---|---|---|
//! | `privacy` | raise it (strict, paranoid) | `--privacy` |
//! | `model` | pick an on-device model | `--model` for anything remote |
//! | `tools.terminal.ceiling` | lower it | `--privacy standard` (the ceiling it grants) |
//! | `tools.disabled` | switch tools off | — |
//! | `protect.never_read`, `protect.patterns` | add protection | — |
//! | `intent` | seal an intent the session is held to | — (flags narrow it further) |
//! | `rights` | issue passports, require them | — |
//!
//! `intent` and `rights` only ever restrict: a passport is checked *in addition to* the gate's
//! capabilities, never instead of them, and an intent can only refuse calls. So the file may set
//! them freely, and `--purpose`/`--allow`/`--forbid` combine with the file's intent so that both
//! apply.
//!
//! A command-line flag is the owner speaking directly, so it wins in both directions. Anything
//! the file tried to loosen is ignored and reported, not silently dropped.

use std::path::{Path, PathBuf};

use cipher_core::audit::Risk;
use cipher_core::context_ir::EntityKind;
use cipher_core::crew::Role;
use cipher_core::secrets::Custom;
use cipher_core::{IntentSpec, PassportRule};
use serde::Deserialize;

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct File {
    pub model: Option<String>,
    pub privacy: Option<String>,
    #[serde(default)]
    pub tools: Tools,
    #[serde(default)]
    pub protect: Protect,
    #[serde(default)]
    pub audit: AuditConfig,
    #[serde(default)]
    pub mcp: Mcp,
    #[serde(default)]
    pub sessions: SessionsConfig,
    #[serde(default)]
    pub crew: CrewConfig,
    /// The intent every session in this project is sealed to (blueprint §15).
    pub intent: Option<IntentSpec>,
    #[serde(default)]
    pub rights: RightsConfig,
}

/// Rights passports (blueprint §11): which values get one, and whether a value without one may
/// be acted on at all.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RightsConfig {
    /// Refuse to act on any protected value no rule gave a passport.
    #[serde(default)]
    pub require: bool,
    #[serde(default)]
    pub passports: Vec<PassportRule>,
}

/// Roles for `--crew`. A project knows its own shape of work: which module a reviewer should
/// look at, whether there is a "release" job worth having.
///
/// A role here can only narrow: its tools are an allowlist filtered by what the registry
/// actually holds, so it cannot reach past the privacy mode or `tools.disabled`. Its brief is
/// scanned like an MCP tool description, because a brief becomes a worker's system prompt and
/// this file is repository content.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CrewConfig {
    pub max_tasks: Option<usize>,
    #[serde(default)]
    pub roles: Vec<RoleEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleEntry {
    pub name: String,
    pub brief: String,
    pub tools: Vec<String>,
}

/// The most roles a project may declare. Every role's name and brief go into the planner's
/// prompt; a hundred of them would be the prompt.
pub const MAX_ROLES: usize = 12;

/// Compile project roles, refusing the whole file if one is not a role.
pub fn compile_roles(entries: &[RoleEntry]) -> Result<Vec<Role>, String> {
    if entries.len() > MAX_ROLES {
        return Err(format!("at most {MAX_ROLES} crew roles ({} declared)", entries.len()));
    }
    entries
        .iter()
        .map(|e| Role::new(&e.name, &e.brief, e.tools.clone()))
        .collect()
}

/// Encrypted session storage, for `--resume`.
///
/// A project file may switch this off or shorten retention. It may also lengthen retention up
/// to 30 days: unlike choosing a model or a shell ceiling, that sends nothing anywhere — it
/// keeps ciphertext on the owner's own disk, under a key the repository cannot reach.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionsConfig {
    #[serde(default = "yes")]
    pub persist: bool,
    #[serde(default = "seven")]
    pub retain_days: u64,
    /// Refuse to save sessions unless the vault key is passphrase-protected. Stricter only:
    /// with an unprotected key, sessions are not saved at all rather than saved under it.
    #[serde(default)]
    pub require_passphrase: bool,
}

impl Default for SessionsConfig {
    fn default() -> Self {
        Self { persist: true, retain_days: 7, require_passphrase: false }
    }
}

fn seven() -> u64 {
    7
}

/// MCP servers this project knows about. Declaring one here starts nothing: a server is a
/// command, and a repository must not be able to run a command on whoever opens it. The owner
/// starts a declared server by name with `--mcp NAME`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mcp {
    #[serde(default)]
    pub servers: Vec<cipher_mcp::ServerConfig>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tools {
    #[serde(default)]
    pub disabled: Vec<String>,
    #[serde(default)]
    pub terminal: Terminal,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Terminal {
    pub ceiling: Option<String>,
    pub timeout_secs: Option<u64>,
    /// Run commands in the Windows sandbox: `true` or `write` (writes confined), `offline`
    /// (no network as well). The file may turn it on; only `--no-sandbox` on the command line
    /// turns it off.
    pub sandbox: Option<SandboxSetting>,
}

/// `sandbox: true`, or `sandbox: write | offline`.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum SandboxSetting {
    On(bool),
    Mode(String),
}

impl SandboxSetting {
    /// The mode asked for: `write`, `offline`, or none.
    pub fn mode(&self) -> Result<Option<&'static str>, String> {
        match self {
            SandboxSetting::On(true) => Ok(Some("write")),
            SandboxSetting::On(false) => Ok(None),
            SandboxSetting::Mode(m) => match m.as_str() {
                "write" | "on" => Ok(Some("write")),
                "offline" => Ok(Some("offline")),
                "off" => Ok(None),
                other => Err(format!("tools.terminal.sandbox: '{other}' is not one of true, write, offline")),
            },
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Protect {
    #[serde(default)]
    pub never_read: Vec<String>,
    #[serde(default)]
    pub patterns: Vec<PatternEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatternEntry {
    pub name: String,
    pub regex: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditConfig {
    #[serde(default = "yes")]
    pub persist: bool,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self { persist: true }
    }
}

fn yes() -> bool {
    true
}

pub fn dir(workspace: &Path) -> PathBuf {
    workspace.join(".cipher")
}

pub fn path(workspace: &Path) -> PathBuf {
    dir(workspace).join("config.yaml")
}

/// Read the project config, if there is one. A malformed file is an error, never ignored:
/// silently falling back to defaults would drop protections the owner thought were on.
pub fn load(workspace: &Path) -> Result<Option<File>, String> {
    let p = path(workspace);
    if !p.exists() {
        return Ok(None);
    }
    let text = std::fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))?;
    serde_yaml::from_str(&text)
        .map(Some)
        .map_err(|e| format!("{}: {e}", p.display()))
}

pub fn parse_risk(s: &str) -> Result<Risk, String> {
    match s.to_ascii_lowercase().as_str() {
        "safe" => Ok(Risk::Safe),
        "low" => Ok(Risk::Low),
        "medium" => Ok(Risk::Medium),
        "high" => Ok(Risk::High),
        "destructive" => Ok(Risk::Destructive),
        other => Err(format!("unknown risk '{other}' (safe|low|medium|high)")),
    }
}

/// Compile owner patterns. They are protected exactly like a detected key — hidden from the
/// model as `CREDENTIAL_NN` and restored by the file tools on write — so a file containing one
/// can still be edited. A distinct kind would make such files un-editable, because no tool
/// declares it may resolve an arbitrary custom kind.
pub fn compile_patterns(entries: &[PatternEntry]) -> Result<Vec<Custom>, String> {
    entries
        .iter()
        .map(|e| Custom::new(&e.name, EntityKind::Credential, &e.regex))
        .collect()
}

/// The config template `cipher init` writes. Every value shown is the default, so an owner who
/// never edits it gets exactly the behaviour they would have had without it.
pub const TEMPLATE: &str = r#"# CIPHER project policy.
#
# This file can make CIPHER stricter for this project, never looser. A setting that would
# weaken protection (a remote model, a higher shell ceiling) is ignored here and needs the
# matching command-line flag instead. Commit this file so everyone gets the same policy.

# The model to use when --model is not given. Only on-device models are honoured from this
# file; choose a remote one with --model on the command line.
# model: ollama:qwen2.5-coder:7b

# standard | strict | paranoid. The file may raise this, not lower it.
# privacy: strict

tools:
  # Tools to switch off entirely for this project.
  disabled: []
  terminal:
    # The riskiest command that may run without refusal: safe | low | medium.
    # ceiling: medium
    timeout_secs: 120
    # Run commands in the Windows sandbox: they may write this project and nothing else.
    # `offline` takes the network away as well.
    # sandbox: true            # or: offline

protect:
  # Paths that are never read at all — not by the file tools, not by search, not by a shell
  # command that names them, and never committed. Globs relative to the project root:
  # a bare name matches at any depth, a path is anchored, a trailing / covers a directory.
  never_read:
    - "*.pem"
    - "*.key"
    - "id_rsa*"
    # - "secrets/"

  # Secret shapes specific to this project. If the regex has a group, only the group is
  # protected. These are hidden from the model and restored on write, like any key.
  patterns: []
    # - name: internal service token
    #   regex: '\bsvc_[A-Za-z0-9]{24}\b'

audit:
  # Write each session's privacy trail to .cipher/audit/. It never contains a protected
  # value — the event type has no field that could hold one.
  persist: true

sessions:
  # Save each session, encrypted, to .cipher/sessions/ so `cipher --resume` can continue it.
  # The key lives in your profile (~/.cipher/vault.key), never in the project, so the files
  # are useless wherever the project folder is copied or committed. Grants are not saved:
  # after a resume, a value must be re-read before it can be written back.
  persist: true
  retain_days: 7
  # Save sessions only if the vault key is passphrase-protected (`cipher key protect`).
  require_passphrase: false

crew:
  # Roles for `cipher --crew`. A role here replaces a built-in of the same name (researcher,
  # coder, tester, reviewer) or adds a new one. Tools are an allowlist: a role never gains a
  # tool the registry does not have, so it cannot reach past the privacy mode. The brief
  # describes a job — a brief that instructs the model is refused, because it ends up in that
  # worker's system prompt and this file is part of the repository.
  # max_tasks: 8
  roles: []
    # - name: payments-reviewer
    #   brief: "Review changes under billing/ for correctness and security. Report findings."
    #   tools: [read_file, search_code, git_diff]

# The intent every session here is sealed to. A call to a tool outside `allow` (or named in
# `forbid`) is refused before the owner is asked, even if every other check would pass.
# Leave `allow` out to cover every available tool. --purpose, --allow and --forbid narrow this
# further; nothing on the command line widens it.
# intent:
#   purpose: coding
#   allow: [read_file, list_files, search_code, search_files, write_file, edit_file, git_status, git_diff]
#   forbid: [git_commit]

rights:
  # Refuse to act on a protected value that no rule below gave a passport.
  require: false
  # Passports issued as values are found. `act` lists the tools that may have such a value
  # restored into a call; `acts` is how many times in total, however often it is re-read.
  passports: []
    # - kinds: [credential]
    #   purposes: [coding]
    #   act: [write_file, edit_file]
    #   ttl_secs: 900
    #   acts: 4

mcp:
  # MCP servers this project can use. Declaring one starts nothing — start it with
  # `cipher --mcp NAME`, because a server is a command and a repository must not be able to
  # run one on whoever opens it. Servers get a minimal environment; list any variables they
  # need by name. Their tools can never receive a protected value.
  servers: []
    # - name: docs
    #   command: npx
    #   args: ["-y", "@example/docs-mcp"]
    #   env: []
    #   risk: medium
"#;

/// What `cipher init` creates. Returns the files it wrote.
pub fn init(workspace: &Path) -> Result<Vec<PathBuf>, String> {
    let root = dir(workspace);
    let config = path(workspace);
    if config.exists() {
        return Err(format!("{} already exists; not overwriting it", config.display()));
    }
    let audit = root.join("audit");
    std::fs::create_dir_all(&audit).map_err(|e| format!("{}: {e}", audit.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // The trail holds no values, but it does name files and refs; keep it the owner's.
        let _ = std::fs::set_permissions(&audit, std::fs::Permissions::from_mode(0o700));
    }
    std::fs::write(&config, TEMPLATE).map_err(|e| format!("{}: {e}", config.display()))?;
    let ignore = root.join(".gitignore");
    std::fs::write(
        &ignore,
        "# Session trails and the report built from them are per-machine; the policy is shared.\n\
         audit/\nreport.html\nsessions/\n",
    )
        .map_err(|e| format!("{}: {e}", ignore.display()))?;
    Ok(vec![config, ignore, audit])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_template_parses_and_means_the_defaults() {
        let file: File = serde_yaml::from_str(TEMPLATE).unwrap();
        assert!(file.model.is_none());
        assert!(file.privacy.is_none());
        assert!(file.tools.disabled.is_empty());
        assert_eq!(file.tools.terminal.timeout_secs, Some(120));
        assert!(file.protect.never_read.contains(&"*.pem".to_string()));
        assert!(file.audit.persist);
    }

    #[test]
    fn intent_and_rights_parse_and_the_template_leaves_them_off() {
        let file: File = serde_yaml::from_str(TEMPLATE).unwrap();
        assert!(file.intent.is_none());
        assert!(!file.rights.require && file.rights.passports.is_empty());

        let file: File = serde_yaml::from_str(
            "intent:\n  purpose: coding\n  forbid: [git_commit]\nrights:\n  require: true\n  passports:\n    - kinds: [credential]\n      purposes: [coding]\n      act: [write_file]\n      acts: 2\n",
        )
        .unwrap();
        let intent = file.intent.unwrap();
        assert_eq!(intent.purpose.unwrap().as_str(), "coding");
        assert_eq!(intent.forbid, vec!["git_commit".to_string()]);
        assert!(file.rights.require);
        assert_eq!(file.rights.passports[0].acts, 2);
        assert!(serde_yaml::from_str::<File>("rights:\n  passports:\n    - kinds: [credential]\n      purposes: [coding]\n      act: []\n      remember: [x]\n").is_err());
        assert!(serde_yaml::from_str::<File>("intent:\n  purpose: Not A Purpose\n").is_err());
    }

    #[test]
    fn a_misspelt_field_is_an_error_not_a_silently_missing_protection() {
        let err = serde_yaml::from_str::<File>("protect:\n  never_reed: ['.env']\n").unwrap_err();
        assert!(err.to_string().contains("never_reed"), "{err}");
    }

    #[test]
    fn init_writes_the_policy_and_refuses_to_overwrite_it() {
        let dir = tempfile::tempdir().unwrap();
        let written = init(dir.path()).unwrap();
        assert!(written.iter().all(|p| p.exists()));
        assert!(init(dir.path()).is_err());
        assert!(load(dir.path()).unwrap().is_some());
    }

    #[test]
    fn a_broken_config_is_reported_rather_than_ignored() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join(".cipher")).unwrap();
        std::fs::write(path(dir.path()), "privacy: [this is not a string").unwrap();
        assert!(load(dir.path()).is_err());
    }

    #[test]
    fn an_invalid_owner_pattern_fails_loading() {
        let entries = vec![PatternEntry { name: "bad".into(), regex: "([".into() }];
        assert!(compile_patterns(&entries).is_err());
    }
}
