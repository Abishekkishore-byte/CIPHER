//! The project as the owner browses it in the console: files, and what has changed.
//!
//! Two rules make this safe to put in a web page. Everything goes through the same
//! [`Workspace`] the agent's tools use, so a path outside the project or a never-read file is
//! refused here exactly as it is for the model. And every secret the detector finds is masked
//! **before** the text leaves the server: the page receives `{"secret": "CREDENTIAL"}` where
//! the value was, never the value. The owner already has the file; the page does not need it.

use std::path::Path;
use std::process::Command;

use cipher_core::secrets::{scan_with, Custom};
use cipher_tools::Workspace;
use serde_json::{json, Value};

use crate::error;

/// The most of one file the console will show.
const MAX_FILE: u64 = 1024 * 1024;
/// The most entries one folder listing returns, and the most files the quick-open index holds.
const MAX_ENTRIES: usize = 2000;
const MAX_INDEX: usize = 5000;
/// Folders that are never listed: tooling noise, not the owner's work.
const SKIP: &[&str] = &[".git", "target", "node_modules", "__pycache__", ".venv", "dist"];

/// `text` as segments, with every detected secret replaced by its kind.
pub(crate) fn mask(text: &str, patterns: &[Custom]) -> Vec<Value> {
    let mut out = Vec::new();
    let mut at = 0;
    for found in scan_with(text, patterns) {
        if found.start < at {
            continue;
        }
        if found.start > at {
            out.push(json!({"t": &text[at..found.start]}));
        }
        out.push(json!({"secret": found.kind.tag()}));
        at = found.end;
    }
    if at < text.len() {
        out.push(json!({"t": &text[at..]}));
    }
    out
}

fn refused(e: impl std::fmt::Display) -> (u16, Value) {
    error(403, format!("not shown: {e}"))
}

/// One folder of the project.
pub(crate) fn list(ws: &Workspace, body: &Value) -> (u16, Value) {
    let rel = body.get("path").and_then(Value::as_str).unwrap_or("").trim_matches('/');
    let dir = match ws.resolve(if rel.is_empty() { "." } else { rel }) {
        Ok(d) => d,
        Err(e) => return refused(e),
    };
    let Ok(read) = std::fs::read_dir(&dir) else { return error(404, "no such folder") };
    let mut entries: Vec<Value> = Vec::new();
    for entry in read.flatten().take(MAX_ENTRIES) {
        let name = entry.file_name().to_string_lossy().to_string();
        let Ok(kind) = entry.file_type() else { continue };
        if kind.is_symlink() || (kind.is_dir() && SKIP.contains(&name.as_str())) {
            continue;
        }
        let path = ws.display(&entry.path());
        let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
        entries.push(json!({"name": name, "path": path, "dir": kind.is_dir(), "size": size, "denied": ws.is_denied(&path)}));
    }
    entries.sort_by(|a, b| {
        (!a["dir"].as_bool().unwrap_or(false), a["name"].as_str().unwrap_or("").to_lowercase())
            .cmp(&(!b["dir"].as_bool().unwrap_or(false), b["name"].as_str().unwrap_or("").to_lowercase()))
    });
    (200, json!({"path": rel, "entries": entries}))
}

/// One file, masked.
pub(crate) fn read(ws: &Workspace, patterns: &[Custom], body: &Value) -> (u16, Value) {
    let Some(rel) = body.get("path").and_then(Value::as_str) else { return error(400, "\"path\" is required") };
    let path = match ws.resolve(rel) {
        Ok(p) => p,
        Err(e) => return refused(e),
    };
    let Ok(meta) = std::fs::metadata(&path) else { return error(404, "no such file") };
    if !meta.is_file() {
        return error(400, "not a file");
    }
    let Ok(bytes) = std::fs::read(&path) else { return error(500, "could not read the file") };
    let truncated = bytes.len() as u64 > MAX_FILE;
    let shown = &bytes[..bytes.len().min(MAX_FILE as usize)];
    if shown.iter().take(8192).any(|b| *b == 0) {
        return (200, json!({"path": ws.display(&path), "size": meta.len(), "binary": true}));
    }
    let text = String::from_utf8_lossy(shown);
    let segments = mask(&text, patterns);
    let secrets = segments.iter().filter(|s| s.get("secret").is_some()).count();
    (
        200,
        json!({"path": ws.display(&path), "size": meta.len(), "binary": false, "truncated": truncated,
               "segments": segments, "secrets": secrets}),
    )
}

/// Every file in the project, for quick open. Never-read files are left out.
pub(crate) fn index(ws: &Workspace) -> (u16, Value) {
    let mut files = Vec::new();
    let mut stack = vec![ws.root().to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(read) = std::fs::read_dir(&dir) else { continue };
        for entry in read.flatten() {
            let Ok(kind) = entry.file_type() else { continue };
            let name = entry.file_name().to_string_lossy().to_string();
            if kind.is_symlink() {
                continue;
            }
            let rel = ws.display(&entry.path());
            if ws.is_denied(&rel) {
                continue;
            }
            if kind.is_dir() {
                if !SKIP.contains(&name.as_str()) {
                    stack.push(entry.path());
                }
            } else if files.len() < MAX_INDEX {
                files.push(rel);
            }
        }
    }
    files.sort();
    (200, json!({"files": files, "complete": files.len() < MAX_INDEX}))
}

fn git(root: &Path, args: &[&str]) -> Result<String, String> {
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(root).args(args);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let out = cmd.output().map_err(|_| "git is not installed".to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

/// What has changed in the project's git working tree: each file's status and its diff,
/// masked line by line. Never-read files are listed but their diffs are not shown.
pub(crate) fn changes(ws: &Workspace, patterns: &[Custom]) -> (u16, Value) {
    let root = ws.root();
    let status = match git(root, &["status", "--porcelain=v1", "--untracked-files=all"]) {
        Ok(s) => s,
        Err(e) if e.contains("not a git repository") => return (200, json!({"git": false, "files": []})),
        Err(e) => return (200, json!({"git": false, "error": e, "files": []})),
    };
    let branch = git(root, &["rev-parse", "--abbrev-ref", "HEAD"]).map(|b| b.trim().to_string()).ok();
    let mut files = Vec::new();
    for line in status.lines().take(500) {
        if line.len() < 4 {
            continue;
        }
        let code = line[..2].trim().to_string();
        let mut path = line[3..].trim().trim_matches('"').to_string();
        if let Some((_, to)) = path.split_once(" -> ") {
            path = to.to_string();
        }
        let denied = ws.is_denied(&path);
        let mut hunks: Vec<Value> = Vec::new();
        let (mut added, mut removed) = (0, 0);
        if !denied {
            let diff = if code == "??" {
                // An untracked file: show it as all added.
                std::fs::read_to_string(root.join(&path))
                    .map(|t| t.lines().take(4000).map(|l| format!("+{l}")).collect::<Vec<_>>().join("\n"))
                    .unwrap_or_default()
            } else {
                git(root, &["diff", "--no-color", "-U3", "HEAD", "--", &path]).unwrap_or_default()
            };
            for line in diff.lines().take(4000) {
                if line.starts_with("diff --git") || line.starts_with("index ") || line.starts_with("--- ") || line.starts_with("+++ ") {
                    continue;
                }
                let (kind, rest) = match line.chars().next() {
                    Some('+') => ("add", &line[1..]),
                    Some('-') => ("del", &line[1..]),
                    Some('@') => ("hunk", line),
                    Some(' ') => ("ctx", &line[1..]),
                    _ => ("ctx", line),
                };
                match kind {
                    "add" => added += 1,
                    "del" => removed += 1,
                    _ => {}
                }
                hunks.push(json!({"k": kind, "s": mask(rest, patterns)}));
            }
        }
        files.push(json!({"path": path, "status": code, "denied": denied, "added": added, "removed": removed, "lines": hunks}));
    }
    (200, json!({"git": true, "branch": branch, "files": files}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_is_masked_before_it_leaves_the_server() {
        let key = concat!("sk", "-live-", "4f8a2bd91c7e5506");
        let text = format!("API_KEY = \"{key}\"\nTIMEOUT = 30\n");
        let segments = mask(&text, &[]);
        let flat = serde_json::to_string(&segments).unwrap();
        assert!(!flat.contains(key), "{flat}");
        assert!(segments.iter().any(|s| s["secret"] == "CREDENTIAL"));
        assert!(flat.contains("TIMEOUT = 30"));
    }

    #[test]
    fn the_browser_sees_only_what_the_workspace_allows() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("app.py"), "x = 1\n").unwrap();
        std::fs::write(dir.path().join(".env"), "TOKEN=abc\n").unwrap();
        std::fs::create_dir(dir.path().join(".git")).unwrap();
        let ws = Workspace::new(dir.path()).unwrap().deny(&[".env".into()]).unwrap();
        let (_, listing) = list(&ws, &json!({}));
        let names: Vec<&str> = listing["entries"].as_array().unwrap().iter().map(|e| e["name"].as_str().unwrap()).collect();
        assert!(names.contains(&"app.py") && !names.contains(&".git"), "{names:?}");
        assert!(listing["entries"].as_array().unwrap().iter().any(|e| e["name"] == ".env" && e["denied"] == true));
        assert_eq!(read(&ws, &[], &json!({"path": ".env"})).0, 403);
        assert_eq!(read(&ws, &[], &json!({"path": "../outside.txt"})).0, 403);
        assert_eq!(read(&ws, &[], &json!({"path": "app.py"})).0, 200);
        let (_, idx) = index(&ws);
        assert_eq!(idx["files"], json!(["app.py"]));
    }
}
