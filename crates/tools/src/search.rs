//! Finding things without reading everything.
//!
//! Search exists so the agent does not have to pull whole files into a model's context to
//! answer "where is X". That is a cost argument, but it is a privacy argument too: the less
//! file content that crosses the boundary, the less there is to classify, vault and redact.

use std::fs;
use std::path::{Path, PathBuf};

use cipher_core::tool::{Tool, ToolCx, ToolResult, ToolSpec};
use cipher_core::trust::Provenance;
use regex::Regex;
use serde_json::{json, Value};

use crate::workspace::Workspace;

/// Directories never worth walking. Skipping them is the difference between a search that
/// returns in milliseconds and one that walks a vendored toolchain.
const SKIP: &[&str] =
    &[".git", "node_modules", "target", "dist", "build", ".venv", "venv", "__pycache__", ".next"];

const MAX_HITS: usize = 200;
const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// Collect files under `dir`, skipping vendored directories and anything the owner denied.
/// Denied paths are skipped silently rather than listed as hidden: the *name* of a denied file
/// is not secret, but a search that returned "3 matches in files you may not read" would just
/// invite the model to look for another way in.
fn walk(ws: &Workspace, dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    for entry in entries.filter_map(Result::ok) {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if SKIP.contains(&name.as_str()) || ws.is_denied(&ws.display(&path)) {
            continue;
        }
        match entry.file_type() {
            Ok(t) if t.is_dir() => walk(ws, &path, out),
            // Symlinks are not followed: a link into a vendored tree turns one search into a
            // walk of the whole disk, and a link out of the workspace would read past it.
            Ok(t) if t.is_file() => out.push(path),
            _ => {}
        }
    }
}

pub struct SearchCode {
    ws: Workspace,
}

impl SearchCode {
    pub fn new(ws: Workspace) -> Self {
        Self { ws }
    }
}

impl Tool for SearchCode {
    fn spec(&self) -> ToolSpec {
        ToolSpec::reader(
            "search_code",
            "Search file contents for a regular expression. Returns path:line:text for each \
             match. Prefer this over reading files when looking for something specific.",
            json!({
                "type": "object",
                "properties": {
                    "pattern": {"type": "string", "description": "Rust regex syntax."},
                    "path": {"type": "string", "description": "Subdirectory to search. Optional."}
                },
                "required": ["pattern"]
            }),
        )
    }

    fn call(&self, arguments: &Value, _cx: &mut ToolCx) -> ToolResult {
        let Some(pattern) = arguments.get("pattern").and_then(Value::as_str) else {
            return ToolResult::err("search_code", "the 'pattern' argument is required");
        };
        let re = match Regex::new(pattern) {
            Ok(re) => re,
            Err(e) => return ToolResult::err("search_code", format!("invalid pattern: {e}")),
        };
        let requested = arguments.get("path").and_then(Value::as_str).unwrap_or(".");
        let root = match self.ws.resolve(requested) {
            Ok(p) => p,
            Err(e) => return ToolResult::err("search_code", format!("{requested}: {e}")),
        };

        let mut files = Vec::new();
        walk(&self.ws, &root, &mut files);
        files.sort();

        let mut hits = Vec::new();
        let mut truncated = false;
        'outer: for file in files {
            if fs::metadata(&file).map(|m| m.len() > MAX_FILE_BYTES).unwrap_or(true) {
                continue;
            }
            let Ok(text) = fs::read_to_string(&file) else { continue };
            for (n, line) in text.lines().enumerate() {
                if re.is_match(line) {
                    if hits.len() >= MAX_HITS {
                        truncated = true;
                        break 'outer;
                    }
                    hits.push(format!(
                        "{}:{}:{}",
                        self.ws.display(&file),
                        n + 1,
                        line.trim_end()
                    ));
                }
            }
        }

        let body = if hits.is_empty() {
            format!("no matches for /{pattern}/")
        } else if truncated {
            format!("{}\n… stopped at {MAX_HITS} matches", hits.join("\n"))
        } else {
            hits.join("\n")
        };
        ToolResult::ok(body, Provenance::ToolOutput { tool: "search_code".into() })
    }
}

pub struct SearchFiles {
    ws: Workspace,
}

impl SearchFiles {
    pub fn new(ws: Workspace) -> Self {
        Self { ws }
    }
}

impl Tool for SearchFiles {
    fn spec(&self) -> ToolSpec {
        ToolSpec::reader(
            "search_files",
            "Find files whose path contains a substring. Use to locate a file before reading it.",
            json!({
                "type": "object",
                "properties": {"name": {"type": "string"}},
                "required": ["name"]
            }),
        )
    }

    fn call(&self, arguments: &Value, _cx: &mut ToolCx) -> ToolResult {
        let Some(needle) = arguments.get("name").and_then(Value::as_str) else {
            return ToolResult::err("search_files", "the 'name' argument is required");
        };
        let needle = needle.to_lowercase();
        let mut files = Vec::new();
        walk(&self.ws, self.ws.root(), &mut files);

        let mut matches: Vec<String> = files
            .iter()
            .map(|f| self.ws.display(f))
            .filter(|shown| shown.to_lowercase().contains(&needle))
            .collect();
        matches.sort();
        matches.truncate(MAX_HITS);

        let body = if matches.is_empty() {
            format!("no files matching '{needle}'")
        } else {
            matches.join("\n")
        };
        ToolResult::ok(body, Provenance::ToolOutput { tool: "search_files".into() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (tempfile::TempDir, Workspace) {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::create_dir_all(dir.path().join("node_modules/pkg")).unwrap();
        fs::write(dir.path().join("src/auth.rs"), "fn login() {}\n// TODO: refresh\n").unwrap();
        fs::write(dir.path().join("src/main.rs"), "fn main() { login(); }\n").unwrap();
        fs::write(dir.path().join("node_modules/pkg/index.js"), "// TODO: vendored\n").unwrap();
        let ws = Workspace::new(dir.path()).unwrap();
        (dir, ws)
    }

    fn cx(ws: &Workspace) -> ToolCx<'_> {
        ToolCx { workspace: ws.root() }
    }

    #[test]
    fn a_match_is_reported_with_path_and_line() {
        let (_g, ws) = fixture();
        let result = SearchCode::new(ws.clone()).call(&json!({"pattern": "fn login"}), &mut cx(&ws));
        assert!(result.ok);
        assert!(result.content.contains("src/auth.rs:1:"), "{}", result.content);
    }

    #[test]
    fn vendored_directories_are_not_searched() {
        let (_g, ws) = fixture();
        let result = SearchCode::new(ws.clone()).call(&json!({"pattern": "TODO"}), &mut cx(&ws));
        assert!(result.content.contains("src/auth.rs"));
        assert!(
            !result.content.contains("node_modules"),
            "vendored code must not drown the results: {}",
            result.content
        );
    }

    #[test]
    fn no_matches_is_a_clear_answer_not_an_error() {
        let (_g, ws) = fixture();
        let result =
            SearchCode::new(ws.clone()).call(&json!({"pattern": "zzz_absent"}), &mut cx(&ws));
        assert!(result.ok);
        assert!(result.content.contains("no matches"));
    }

    #[test]
    fn an_invalid_pattern_is_reported_to_the_caller() {
        let (_g, ws) = fixture();
        let result = SearchCode::new(ws.clone()).call(&json!({"pattern": "([unclosed"}), &mut cx(&ws));
        assert!(!result.ok);
        assert!(result.content.contains("invalid pattern"));
    }

    #[test]
    fn searching_outside_the_workspace_is_refused() {
        let (_g, ws) = fixture();
        let result = SearchCode::new(ws.clone())
            .call(&json!({"pattern": "x", "path": "../.."}), &mut cx(&ws));
        assert!(!result.ok);
    }

    #[test]
    fn a_denied_file_is_never_searched() {
        let (dir, ws) = fixture();
        fs::write(dir.path().join("prod.pem"), "TODO: rotate this key\n").unwrap();
        let ws = ws.deny(&["*.pem".to_string()]).unwrap();
        let result = SearchCode::new(ws.clone()).call(&json!({"pattern": "TODO"}), &mut cx(&ws));
        assert!(result.content.contains("src/auth.rs"));
        assert!(!result.content.contains("prod.pem"), "{}", result.content);
        let found = SearchFiles::new(ws.clone()).call(&json!({"name": "pem"}), &mut cx(&ws));
        assert!(!found.content.contains("prod.pem"), "{}", found.content);
    }

    #[test]
    fn files_are_found_by_path_substring() {
        let (_g, ws) = fixture();
        let result = SearchFiles::new(ws.clone()).call(&json!({"name": "auth"}), &mut cx(&ws));
        assert!(result.content.contains("src/auth.rs"));
        assert!(!result.content.contains("main.rs"));
    }
}
