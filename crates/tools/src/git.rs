//! Git, as a set of named read-only tools rather than a shell command.
//!
//! `git status` could be reached through `run_command`, and that is exactly the reason not to
//! leave it there. A dedicated tool passes a **fixed argument vector** to the `git` binary
//! with no shell in between, so there is no command line for a model to extend: the arguments
//! are chosen here, not composed from model text. Reading history is then genuinely safe, and
//! the risky half of git stays behind `run_command`'s classifier and the owner's approval.
//!
//! Two write tools are here too, `git_add` and `git_commit`, because committing is the moment
//! a secret stops being a local mistake and becomes a permanent one. `git_commit` scans the
//! lines the staged change *adds* and refuses to run if any of them is a secret. History,
//! rewriting, pushing and branch deletion stay behind `run_command`, where the classifier
//! treats them as HIGH or DESTRUCTIVE.

use std::process::Command;

use cipher_core::audit::Risk;
use cipher_core::secrets::{scan_with, Custom};
use cipher_core::tool::{Tool, ToolCx, ToolResult, ToolSpec};
use cipher_core::trust::Provenance;
use serde_json::{json, Value};

use crate::workspace::Workspace;

/// One read-only git subcommand, with its arguments fixed at construction.
pub struct GitRead {
    ws: Workspace,
    name: &'static str,
    description: &'static str,
    args: &'static [&'static str],
}

impl GitRead {
    pub fn status(ws: Workspace) -> Self {
        Self {
            ws,
            name: "git_status",
            description: "Show the working tree status: what is modified, staged and untracked.",
            args: &["status", "--short", "--branch"],
        }
    }

    pub fn diff(ws: Workspace) -> Self {
        Self {
            ws,
            name: "git_diff",
            description: "Show unstaged changes in the working tree.",
            args: &["diff"],
        }
    }

    pub fn log(ws: Workspace) -> Self {
        Self {
            ws,
            name: "git_log",
            description: "Show the last 20 commits, one line each.",
            args: &["log", "--oneline", "-20"],
        }
    }
}

impl Tool for GitRead {
    fn spec(&self) -> ToolSpec {
        // No parameters at all: nothing a model writes reaches the argument vector.
        ToolSpec::reader(
            self.name,
            self.description,
            json!({"type": "object", "properties": {}}),
        )
    }

    fn call(&self, _arguments: &Value, _cx: &mut ToolCx) -> ToolResult {
        let output = Command::new("git").args(self.args).current_dir(self.ws.root()).output();
        match output {
            Err(e) => ToolResult::err(self.name, format!("git could not be run: {e}")),
            Ok(out) => {
                let stdout = String::from_utf8_lossy(&out.stdout).trim_end().to_string();
                let stderr = String::from_utf8_lossy(&out.stderr).trim_end().to_string();
                if !out.status.success() {
                    return ToolResult::err(
                        self.name,
                        if stderr.is_empty() { "git failed".into() } else { stderr },
                    );
                }
                let stdout = if self.name == "git_diff" { filter_diff(&self.ws, &stdout) } else { stdout };
                let body = if stdout.is_empty() { "(nothing to report)".into() } else { stdout };
                ToolResult::ok(body, Provenance::ToolOutput { tool: self.name.into() })
            }
        }
    }
}


/// Drop the sections of a unified diff that belong to denied files. The *name* stays visible
/// as a one-line note so the model knows the file changed; its content does not.
fn filter_diff(ws: &Workspace, diff: &str) -> String {
    let mut out = String::new();
    let mut skipping = false;
    for line in diff.split_inclusive('\n') {
        if let Some(rest) = line.strip_prefix("diff --git a/") {
            let path = rest.split(" b/").next().unwrap_or("").trim();
            skipping = ws.is_denied(path);
            if skipping {
                out.push_str(&format!("diff --git a/{path} (content withheld: denied path)\n"));
                continue;
            }
        }
        if !skipping {
            out.push_str(line);
        }
    }
    out
}

fn git(ws: &Workspace, args: &[&str]) -> Result<String, String> {
    let out = Command::new("git")
        .args(args)
        .current_dir(ws.root())
        .output()
        .map_err(|e| format!("git could not be run: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(if err.is_empty() { "git failed".into() } else { err })
    }
}

/// Stage files. Paths go through the workspace, so a denied or escaping path cannot be staged
/// by naming it — and the commit scan below catches one staged indirectly by `git add .`.
pub struct GitAdd {
    ws: Workspace,
}

impl GitAdd {
    pub fn new(ws: Workspace) -> Self {
        Self { ws }
    }
}

impl Tool for GitAdd {
    fn spec(&self) -> ToolSpec {
        ToolSpec::reader(
            "git_add",
            "Stage files for the next commit. Paths are relative to the workspace root.",
            json!({
                "type": "object",
                "properties": {
                    "paths": {"type": "array", "items": {"type": "string"}}
                },
                "required": ["paths"]
            }),
        )
        .risk(Risk::Low)
        .operation("stage")
    }

    fn call(&self, arguments: &Value, _cx: &mut ToolCx) -> ToolResult {
        let Some(paths) = arguments.get("paths").and_then(Value::as_array) else {
            return ToolResult::err("git_add", "the 'paths' argument must be a list of paths");
        };
        let mut resolved = Vec::new();
        for path in paths {
            let Some(path) = path.as_str() else {
                return ToolResult::err("git_add", "every entry in 'paths' must be a string");
            };
            match self.ws.resolve(path) {
                Ok(p) => resolved.push(p),
                Err(e) => return ToolResult::err("git_add", format!("{path}: {e}")),
            }
        }
        if resolved.is_empty() {
            return ToolResult::err("git_add", "no paths given");
        }
        let mut args: Vec<String> = vec!["add".into(), "--".into()];
        // Relative, not the canonical absolute path: on Windows that is a `\\?\` verbatim
        // path, which git does not reliably accept.
        args.extend(resolved.iter().map(|p| {
            let shown = self.ws.display(p);
            if shown.is_empty() { ".".to_string() } else { shown }
        }));
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        match git(&self.ws, &args) {
            Ok(_) => ToolResult::ok(
                format!("Staged {} path(s).", resolved.len()),
                Provenance::ToolOutput { tool: "git_add".into() },
            ),
            Err(e) => ToolResult::err("git_add", e),
        }
    }
}

/// What the pre-commit scan found. Never carries the value — naming it in a refusal would put
/// the secret straight into the transcript the refusal is written to.
#[derive(Debug, PartialEq, Eq)]
pub struct Finding {
    pub file: String,
    pub line: usize,
    pub evidence: String,
}

/// Scan the *added* lines of the staged diff. Lines already in history are not re-flagged:
/// the question a commit answers is "does this change introduce a secret", and refusing every
/// commit to a repository that already tracked a key would make the check something people
/// learn to switch off.
pub fn scan_staged(ws: &Workspace, patterns: &[Custom]) -> Result<Vec<Finding>, String> {
    let names = git(ws, &["diff", "--cached", "--name-only"])?;
    let mut findings: Vec<Finding> = names
        .lines()
        .filter(|name| ws.is_denied(name))
        .map(|name| Finding {
            file: name.to_string(),
            line: 0,
            evidence: "file is on the owner's never-read list".into(),
        })
        .collect();

    let diff = git(ws, &["diff", "--cached", "-U0", "--no-color"])?;
    let mut file = String::new();
    let mut line_no = 0usize;
    for line in diff.lines() {
        if let Some(rest) = line.strip_prefix("+++ ") {
            file = rest.strip_prefix("b/").unwrap_or(rest).to_string();
        } else if let Some(hunk) = line.strip_prefix("@@ ") {
            // "@@ -a,b +c,d @@": the added side starts at c.
            line_no = hunk
                .split_whitespace()
                .find_map(|part| part.strip_prefix('+'))
                .and_then(|range| range.split(',').next())
                .and_then(|n| n.parse().ok())
                .unwrap_or(0);
        } else if let Some(added) = line.strip_prefix('+') {
            for found in scan_with(added, patterns) {
                findings.push(Finding {
                    file: file.clone(),
                    line: line_no,
                    evidence: found.evidence.to_string(),
                });
            }
            line_no += 1;
        }
    }
    Ok(findings)
}

/// Commit what is staged — after the scan, never instead of it.
pub struct GitCommit {
    ws: Workspace,
    patterns: Vec<Custom>,
}

impl GitCommit {
    pub fn new(ws: Workspace, patterns: Vec<Custom>) -> Self {
        Self { ws, patterns }
    }
}

impl Tool for GitCommit {
    fn spec(&self) -> ToolSpec {
        ToolSpec::reader(
            "git_commit",
            "Commit the staged changes with a message. The staged diff is scanned for secrets \
             first and the commit is refused if any are found.",
            json!({
                "type": "object",
                "properties": {"message": {"type": "string"}},
                "required": ["message"]
            }),
        )
        .risk(Risk::Medium)
        .operation("commit")
        .confirm()
    }

    fn call(&self, arguments: &Value, _cx: &mut ToolCx) -> ToolResult {
        let Some(message) = arguments.get("message").and_then(Value::as_str) else {
            return ToolResult::err("git_commit", "the 'message' argument is required");
        };
        if message.trim().is_empty() {
            return ToolResult::err("git_commit", "a commit message is required");
        }

        let findings = match scan_staged(&self.ws, &self.patterns) {
            Ok(f) => f,
            Err(e) => return ToolResult::err("git_commit", e),
        };
        if !findings.is_empty() {
            let lines: Vec<String> = findings
                .iter()
                .map(|f| {
                    if f.line == 0 {
                        format!("  {}: {}", f.file, f.evidence)
                    } else {
                        format!("  {}:{}: {}", f.file, f.line, f.evidence)
                    }
                })
                .collect();
            return ToolResult::err(
                "git_commit",
                format!(
                    "refused: the staged changes would commit {} secret(s). Unstage them or \
                     move the value to the environment:\n{}",
                    findings.len(),
                    lines.join("\n")
                ),
            );
        }

        // The message is a single argv element with no shell in between, so nothing in it can
        // become a flag or a second command.
        match git(&self.ws, &["commit", "-m", message]) {
            Ok(out) => ToolResult::ok(
                out.lines().next().unwrap_or("committed").to_string(),
                Provenance::ToolOutput { tool: "git_commit".into() },
            ),
            Err(e) => ToolResult::err("git_commit", e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn git(dir: &std::path::Path, args: &[&str]) -> bool {
        Command::new("git")
            .args(args)
            .current_dir(dir)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    /// A real repository, or `None` when git is not installed — the tests then skip rather
    /// than fail on a machine that simply has no git.
    fn repo() -> Option<(tempfile::TempDir, Workspace)> {
        let dir = tempfile::tempdir().unwrap();
        if !git(dir.path(), &["init", "-q"]) {
            return None;
        }
        git(dir.path(), &["config", "user.email", "t@example.com"]);
        git(dir.path(), &["config", "user.name", "Test"]);
        std::fs::write(dir.path().join("a.txt"), "one\n").unwrap();
        git(dir.path(), &["add", "a.txt"]);
        git(dir.path(), &["commit", "-q", "-m", "first"]);
        let ws = Workspace::new(dir.path()).unwrap();
        Some((dir, ws))
    }


    fn staged(dir: &std::path::Path, name: &str, content: &str) {
        if let Some(parent) = dir.join(name).parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(dir.join(name), content).unwrap();
        git(dir, &["add", name]);
    }

    #[test]
    fn a_commit_that_adds_a_key_is_refused_without_naming_the_key() {
        let Some((dir, ws)) = repo() else { return };
        staged(dir.path(), "config.py", "API_KEY = \"sk-live-4f8a2bd91c7e5506\"\n");
        let mut cx = ToolCx { workspace: ws.root() };
        let result =
            GitCommit::new(ws.clone(), vec![]).call(&json!({"message": "add config"}), &mut cx);
        assert!(!result.ok);
        assert!(result.content.contains("config.py:1"), "{}", result.content);
        assert!(!result.content.contains("sk-live"), "the refusal leaked the key");
        // And nothing was committed.
        let log = GitRead::log(ws.clone()).call(&json!({}), &mut cx);
        assert!(!log.content.contains("add config"));
    }

    #[test]
    fn a_clean_commit_goes_through() {
        let Some((dir, ws)) = repo() else { return };
        staged(dir.path(), "b.txt", "just text\n");
        let mut cx = ToolCx { workspace: ws.root() };
        let result =
            GitCommit::new(ws.clone(), vec![]).call(&json!({"message": "add b"}), &mut cx);
        assert!(result.ok, "{}", result.content);
        let log = GitRead::log(ws.clone()).call(&json!({}), &mut cx);
        assert!(log.content.contains("add b"));
    }

    #[test]
    fn an_owner_pattern_blocks_a_commit_the_built_in_rules_would_allow() {
        let Some((dir, ws)) = repo() else { return };
        staged(dir.path(), "notes.md", "assigned to EMP-204519\n");
        let custom = vec![Custom::new(
            "employee id",
            cipher_core::context_ir::EntityKind::Other("employee_id".into()),
            r"\bEMP-(\d{6})\b",
        )
        .unwrap()];
        let mut cx = ToolCx { workspace: ws.root() };
        let result = GitCommit::new(ws.clone(), custom).call(&json!({"message": "notes"}), &mut cx);
        assert!(!result.ok);
        assert!(result.content.contains("owner-defined pattern"), "{}", result.content);
    }

    #[test]
    fn a_denied_file_staged_indirectly_is_caught_at_commit() {
        let Some((dir, ws)) = repo() else { return };
        staged(dir.path(), "deploy/prod.pem", "not even secret-looking\n");
        let ws = ws.deny(&["*.pem".to_string()]).unwrap();
        let mut cx = ToolCx { workspace: ws.root() };
        let result = GitCommit::new(ws.clone(), vec![]).call(&json!({"message": "x"}), &mut cx);
        assert!(!result.ok);
        assert!(result.content.contains("never-read list"), "{}", result.content);
    }

    #[test]
    fn a_denied_path_cannot_be_staged_by_name() {
        let Some((dir, ws)) = repo() else { return };
        std::fs::write(dir.path().join(".env"), "X=1\n").unwrap();
        let ws = ws.deny(&[".env".to_string()]).unwrap();
        let mut cx = ToolCx { workspace: ws.root() };
        let result = GitAdd::new(ws.clone()).call(&json!({"paths": [".env"]}), &mut cx);
        assert!(!result.ok);
    }

    #[test]
    fn a_diff_withholds_the_content_of_denied_files() {
        let Some((dir, ws)) = repo() else { return };
        std::fs::write(dir.path().join("a.txt"), "one\ntwo\n").unwrap();
        std::fs::write(dir.path().join("secret.pem"), "k1\n").unwrap();
        git(dir.path(), &["add", "secret.pem"]);
        git(dir.path(), &["commit", "-q", "-m", "pem"]);
        std::fs::write(dir.path().join("secret.pem"), "PRIVATE-MATERIAL\n").unwrap();
        let ws = ws.deny(&["*.pem".to_string()]).unwrap();
        let mut cx = ToolCx { workspace: ws.root() };
        let result = GitRead::diff(ws.clone()).call(&json!({}), &mut cx);
        assert!(result.content.contains("two"), "{}", result.content);
        assert!(result.content.contains("content withheld"), "{}", result.content);
        assert!(!result.content.contains("PRIVATE-MATERIAL"), "{}", result.content);
    }

    #[test]
    fn status_reports_an_untracked_file() {
        let Some((dir, ws)) = repo() else { return };
        std::fs::write(dir.path().join("new.txt"), "x").unwrap();
        let mut cx = ToolCx { workspace: ws.root() };
        let result = GitRead::status(ws.clone()).call(&json!({}), &mut cx);
        assert!(result.ok, "{}", result.content);
        assert!(result.content.contains("new.txt"), "{}", result.content);
    }

    #[test]
    fn log_shows_the_commit_that_was_made() {
        let Some((_dir, ws)) = repo() else { return };
        let mut cx = ToolCx { workspace: ws.root() };
        let result = GitRead::log(ws.clone()).call(&json!({}), &mut cx);
        assert!(result.ok, "{}", result.content);
        assert!(result.content.contains("first"));
    }

    #[test]
    fn git_tools_take_no_arguments_and_resolve_nothing() {
        let Some((_dir, ws)) = repo() else { return };
        let spec = GitRead::diff(ws).spec();
        assert_eq!(spec.parameters["properties"], json!({}));
        assert!(spec.may_resolve.is_empty());
    }

    #[test]
    fn arguments_a_model_supplies_are_ignored_entirely() {
        let Some((_dir, ws)) = repo() else { return };
        let mut cx = ToolCx { workspace: ws.root() };
        // Nothing here can reach the argument vector — it is fixed at construction.
        let result = GitRead::log(ws.clone())
            .call(&json!({"args": ["--all", "; rm -rf /"], "extra": "--force"}), &mut cx);
        assert!(result.ok);
        assert!(result.content.contains("first"));
    }
}
