//! Filesystem tools.
//!
//! These return **real file contents**. That is deliberate and it is safe only because of
//! where they sit: a tool runs inside the trust boundary, and its result goes through
//! [`cipher_core::output::protect`] on the way to a model. Putting the redaction in the tool
//! would be the wrong place twice over — every new tool would have to remember to do it, and
//! a tool that needs to *act* on a real value could no longer see one.
//!
//! So: tools handle real values, the harness decides who gets to see them.

use std::fs;
use std::path::PathBuf;

use cipher_core::audit::Risk;
use cipher_core::context_ir::EntityKind;
use cipher_core::tool::{Tool, ToolCx, ToolResult, ToolSpec};
use cipher_core::trust::Provenance;
use serde_json::{json, Value};

use crate::workspace::Workspace;

/// Files above this are summarised rather than returned. A model cannot use half a megabyte
/// of minified vendor code, and paying to tokenize it is the fastest way to end a session.
const MAX_BYTES: usize = 256 * 1024;

fn arg<'a>(arguments: &'a Value, name: &str) -> Result<&'a str, String> {
    arguments
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("the '{name}' argument is required and must be a string"))
}

/// Resolve a path argument through the workspace boundary, flattening both failure modes into
/// the one message a model should see.
/// `text` with Windows line endings.
fn to_crlf(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\n', "\r\n")
}

/// Whether every line break in `text` is CRLF (and it has at least one).
fn is_crlf(text: &str) -> bool {
    text.contains("\r\n") && text.matches('\n').count() == text.matches("\r\n").count()
}

/// The one place `old` matches `text` once whitespace is set aside: line by line, with each
/// line's indentation and trailing spaces ignored. `Ok(range)` of the matching lines (byte
/// offsets, whole lines); `Err(n)` with the number of matches when it is not exactly one.
fn loose_match(text: &str, old: &str) -> Result<(usize, usize, String), usize> {
    let want: Vec<&str> = old.lines().map(str::trim).collect();
    let first = want.iter().position(|l| !l.is_empty()).unwrap_or(0);
    let last = want.iter().rposition(|l| !l.is_empty()).map_or(0, |i| i + 1);
    let want = &want[first..last.max(first)];
    if want.is_empty() {
        return Err(0);
    }
    // Byte offsets of every line start, so a match maps back onto the file exactly.
    let mut starts = vec![0usize];
    starts.extend(text.match_indices('\n').map(|(i, _)| i + 1));
    let lines: Vec<&str> = text.lines().collect();
    let mut found = Vec::new();
    for at in 0..lines.len().saturating_sub(want.len() - 1) {
        if want.iter().enumerate().all(|(k, w)| lines[at + k].trim() == *w) {
            found.push(at);
        }
    }
    match found.as_slice() {
        [at] => {
            let end_line = at + want.len();
            let end = starts.get(end_line).copied().unwrap_or(text.len());
            let indent: String = lines[*at].chars().take_while(|c| c.is_whitespace()).collect();
            Ok((starts[*at], end, indent))
        }
        many => Err(many.len()),
    }
}

/// The lines of `text` most like `old`, numbered, for an edit that matched nothing: a model that
/// copied the text loosely can correct itself from these instead of guessing again.
fn closest_lines(text: &str, old: &str) -> Option<String> {
    let want: Vec<&str> = old.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    let lines: Vec<&str> = text.lines().collect();
    if want.is_empty() || lines.is_empty() {
        return None;
    }
    let words = |l: &str| l.split(|c: char| !c.is_alphanumeric() && c != '_').filter(|w| !w.is_empty()).map(str::to_lowercase).collect::<std::collections::HashSet<_>>();
    let wanted: Vec<_> = want.iter().map(|l| words(l)).collect();
    let score_line = |line: &str, w: &std::collections::HashSet<String>| {
        let have = words(line);
        if w.is_empty() { 0 } else { w.intersection(&have).count() * 100 / w.len() }
    };
    let span = want.len().min(lines.len());
    let (best, score) = (0..=lines.len() - span)
        .map(|at| (at, (0..span).map(|k| score_line(lines[at + k], &wanted[k])).sum::<usize>()))
        .max_by_key(|&(_, sc)| sc)?;
    if score == 0 {
        return None;
    }
    let from = best.saturating_sub(1);
    let to = (best + span + 1).min(lines.len());
    Some((from..to).map(|i| format!("{:>4} | {}", i + 1, lines[i])).collect::<Vec<_>>().join("\n"))
}

fn path_arg(ws: &Workspace, arguments: &Value, name: &str) -> Result<PathBuf, String> {
    let raw = arg(arguments, name)?;
    ws.resolve(raw).map_err(|e| format!("{raw}: {e}"))
}

/// [`path_arg`] for a path about to be changed: protected files are refused as well.
fn write_arg(ws: &Workspace, arguments: &Value, name: &str) -> Result<PathBuf, String> {
    let raw = arg(arguments, name)?;
    ws.resolve_write(raw).map_err(|e| format!("{raw}: {e}"))
}

pub struct ReadFile {
    ws: Workspace,
}

impl ReadFile {
    pub fn new(ws: Workspace) -> Self {
        Self { ws }
    }
}

impl Tool for ReadFile {
    fn spec(&self) -> ToolSpec {
        ToolSpec::reader(
            "read_file",
            "Read a UTF-8 text file from the workspace. Paths are relative to the workspace root.",
            json!({
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Workspace-relative path."}
                },
                "required": ["path"]
            }),
        )
    }

    fn call(&self, arguments: &Value, _cx: &mut ToolCx) -> ToolResult {
        let path = match path_arg(&self.ws, arguments, "path") {
            Ok(p) => p,
            Err(e) => return ToolResult::err("read_file", e),
        };
        let shown = self.ws.display(&path);

        match fs::read(&path) {
            Err(e) => ToolResult::err("read_file", format!("{shown}: {e}")),
            Ok(bytes) if bytes.len() > MAX_BYTES => ToolResult::err(
                "read_file",
                format!(
                    "{shown} is {} bytes, over the {MAX_BYTES}-byte limit. Search it instead.",
                    bytes.len()
                ),
            ),
            Ok(bytes) => match String::from_utf8(bytes) {
                Err(_) => ToolResult::err("read_file", format!("{shown} is not UTF-8 text")),
                Ok(text) => {
                    ToolResult::ok(text, Provenance::FileContent { path: shown })
                }
            },
        }
    }
}

pub struct WriteFile {
    ws: Workspace,
}

impl WriteFile {
    pub fn new(ws: Workspace) -> Self {
        Self { ws }
    }
}

impl Tool for WriteFile {
    fn spec(&self) -> ToolSpec {
        ToolSpec::reader(
            "write_file",
            "Write a file, creating parent directories and replacing any existing content. \
             Prefer edit_file for changing part of a file.",
            json!({
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "content": {"type": "string"}
                },
                "required": ["path", "content"]
            }),
        )
        .risk(Risk::Medium)
        .operation("write")
        // The whole point of the gate: a model writes back the reference it was shown, and the
        // real key goes into the file without the model ever holding it.
        .may_resolve(&[EntityKind::Credential])
    }

    fn call(&self, arguments: &Value, cx: &mut ToolCx) -> ToolResult {
        let path = match write_arg(&self.ws, arguments, "path") {
            Ok(p) => p,
            Err(e) => return ToolResult::err("write_file", e),
        };
        let content = match arg(arguments, "content") {
            Ok(c) => c,
            Err(e) => return ToolResult::err("write_file", e),
        };
        let shown = self.ws.display(&path);

        if let Some(parent) = path.parent() {
            if let Err(e) = fs::create_dir_all(parent) {
                return ToolResult::err("write_file", format!("{shown}: {e}"));
            }
        }
        // What was there, so the change can be undone (see cipher_core::checkpoint).
        let before = fs::read(&path).ok();
        // A model writes `\n`. Rewriting a Windows-style file keeps its line endings, so the
        // change is the change made and not every line of the file.
        let content = match before.as_deref().map(std::str::from_utf8) {
            Some(Ok(old)) if is_crlf(old) => to_crlf(content),
            _ => content.to_string(),
        };
        let content = content.as_str();
        match fs::write(&path, content) {
            Ok(()) => {
                cx.record("write_file", &shown, before, content.as_bytes());
                ToolResult::ok(
                format!("Wrote {} bytes to {shown}.", content.len()),
                Provenance::ToolOutput { tool: "write_file".into() },
            )
            }
            Err(e) => ToolResult::err("write_file", format!("{shown}: {e}")),
        }
    }
}

pub struct EditFile {
    ws: Workspace,
}

impl EditFile {
    pub fn new(ws: Workspace) -> Self {
        Self { ws }
    }
}

impl Tool for EditFile {
    fn spec(&self) -> ToolSpec {
        ToolSpec::reader(
            "edit_file",
            "Replace an exact string in a file. The string must appear exactly once, so \
             include enough surrounding context to make it unique.",
            json!({
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "old": {"type": "string", "description": "Exact text to replace."},
                    "new": {"type": "string", "description": "Replacement text."}
                },
                "required": ["path", "old", "new"]
            }),
        )
        .risk(Risk::Medium)
        .operation("write")
        .may_resolve(&[EntityKind::Credential])
    }

    fn call(&self, arguments: &Value, cx: &mut ToolCx) -> ToolResult {
        let path = match write_arg(&self.ws, arguments, "path") {
            Ok(p) => p,
            Err(e) => return ToolResult::err("edit_file", e),
        };
        let (old, new) = match (arg(arguments, "old"), arg(arguments, "new")) {
            (Ok(o), Ok(n)) => (o, n),
            (Err(e), _) | (_, Err(e)) => return ToolResult::err("edit_file", e),
        };
        let shown = self.ws.display(&path);

        let original = match fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) => return ToolResult::err("edit_file", format!("{shown}: {e}")),
        };

        // Git checks files out with CRLF on Windows and a model writes `\n`, so a multi-line
        // `old` would never match. If the text is not there as written, look for it in the
        // file's own line endings and keep them.
        let (old, new) = if !original.contains(old) && original.contains("\r\n") {
            (to_crlf(old), to_crlf(new))
        } else {
            (old.to_string(), new.to_string())
        };
        let (old, new) = (old.as_str(), new.as_str());

        // Ambiguity is refused rather than resolved by guessing. "First match wins" silently
        // edits the wrong call site in a file that repeats a line, and the run continues as if
        // it had worked.
        match original.matches(old).count() {
            // Power for small models: text copied with different spacing or indentation is
            // matched line by line, if it fits exactly one place; otherwise the closest lines
            // are shown, so the next try can copy them.
            0 => match loose_match(&original, old) {
                Ok((start, end, indent)) => {
                    let eol = if original[start..end].contains("\r\n") || is_crlf(&original) { "\r\n" } else { "\n" };
                    let base = new.lines().find(|l| !l.trim().is_empty()).map_or(0, |l| l.len() - l.trim_start().len());
                    let mut body: String = new
                        .lines()
                        .map(|l| {
                            let cut = l.len() - l.trim_start().len();
                            if l.trim().is_empty() { String::new() } else { format!("{indent}{}{}", " ".repeat(cut.saturating_sub(base)), l.trim_start()) }
                        })
                        .collect::<Vec<_>>()
                        .join(eol);
                    if original[start..end].ends_with('\n') {
                        body.push_str(eol);
                    }
                    let updated = format!("{}{body}{}", &original[..start], &original[end..]);
                    match fs::write(&path, &updated) {
                        Ok(()) => {
                            cx.record("edit_file", &shown, Some(original.clone().into_bytes()), updated.as_bytes());
                            ToolResult::ok(
                                format!("Edited {shown} (the text matched once with spacing and indentation set aside)."),
                                Provenance::ToolOutput { tool: "edit_file".into() },
                            )
                        }
                        Err(e) => ToolResult::err("edit_file", format!("{shown}: {e}")),
                    }
                }
                Err(n) if n > 1 => ToolResult::err("edit_file", format!("that text appears {n} times in {shown} once spacing is set aside; include more context to identify which one")),
                Err(_) => ToolResult::err("edit_file", match closest_lines(&original, old) {
                    Some(near) => format!("that text does not appear in {shown}. The closest lines are:\n{near}\nCopy the text exactly as it appears there."),
                    None => format!("that text does not appear in {shown}"),
                }),
            },
            1 => {
                let updated = original.replacen(old, new, 1);
                match fs::write(&path, &updated) {
                    Ok(()) => {
                        cx.record("edit_file", &shown, Some(original.clone().into_bytes()), updated.as_bytes());
                        ToolResult::ok(format!("Edited {shown}."), Provenance::ToolOutput { tool: "edit_file".into() })
                    }
                    Err(e) => ToolResult::err("edit_file", format!("{shown}: {e}")),
                }
            }
            n => ToolResult::err(
                "edit_file",
                format!("that text appears {n} times in {shown}; include more context to \
                         identify which one"),
            ),
        }
    }
}

pub struct ListDirectory {
    ws: Workspace,
}

impl ListDirectory {
    pub fn new(ws: Workspace) -> Self {
        Self { ws }
    }
}

impl Tool for ListDirectory {
    fn spec(&self) -> ToolSpec {
        ToolSpec::reader(
            "list_directory",
            "List the entries of a directory in the workspace. Omit 'path' for the root.",
            json!({
                "type": "object",
                "properties": {"path": {"type": "string"}}
            }),
        )
    }

    fn call(&self, arguments: &Value, _cx: &mut ToolCx) -> ToolResult {
        let requested = arguments.get("path").and_then(Value::as_str).unwrap_or(".");
        let path = match self.ws.resolve(requested) {
            Ok(p) => p,
            Err(e) => return ToolResult::err("list_directory", format!("{requested}: {e}")),
        };
        let shown = self.ws.display(&path);

        let mut entries = match fs::read_dir(&path) {
            Ok(entries) => entries
                .filter_map(Result::ok)
                .map(|e| {
                    let name = e.file_name().to_string_lossy().into_owned();
                    let is_dir = e.file_type().map(|t| t.is_dir()).unwrap_or(false);
                    if is_dir {
                        format!("{name}/")
                    } else {
                        name
                    }
                })
                .collect::<Vec<_>>(),
            Err(e) => return ToolResult::err("list_directory", format!("{shown}: {e}")),
        };
        entries.sort();

        let body = if entries.is_empty() {
            format!("{shown} is empty")
        } else {
            entries.join("\n")
        };
        ToolResult::ok(body, Provenance::ToolOutput { tool: "list_directory".into() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (tempfile::TempDir, Workspace) {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::write(dir.path().join("src/app.py"), "KEY = \"a\"\nrun()\nrun()\n").unwrap();
        let ws = Workspace::new(dir.path()).unwrap();
        (dir, ws)
    }

    fn cx(ws: &Workspace) -> ToolCx<'_> {
        ToolCx::new(ws.root())
    }

    #[test]
    fn reading_returns_the_real_contents_and_marks_them_as_file_content() {
        let (_g, ws) = fixture();
        let tool = ReadFile::new(ws.clone());
        let result = tool.call(&json!({"path": "src/app.py"}), &mut cx(&ws));
        assert!(result.ok);
        assert!(result.content.starts_with("KEY = \"a\""));
        assert!(matches!(result.provenance, Provenance::FileContent { .. }));
        assert!(!result.provenance.is_authoritative());
    }

    #[test]
    fn reading_outside_the_workspace_fails_without_touching_the_disk() {
        let (_g, ws) = fixture();
        let tool = ReadFile::new(ws.clone());
        let result = tool.call(&json!({"path": "../../../etc/passwd"}), &mut cx(&ws));
        assert!(!result.ok);
        assert!(result.content.contains("outside the workspace"), "{}", result.content);
    }

    #[test]
    fn writing_creates_missing_parents() {
        let (_g, ws) = fixture();
        let tool = WriteFile::new(ws.clone());
        let result = tool.call(
            &json!({"path": "a/b/c.txt", "content": "hello"}),
            &mut cx(&ws),
        );
        assert!(result.ok, "{}", result.content);
        assert_eq!(fs::read_to_string(ws.resolve("a/b/c.txt").unwrap()).unwrap(), "hello");
    }

    #[test]
    fn write_file_declares_that_it_may_restore_a_credential() {
        let (_g, ws) = fixture();
        assert_eq!(WriteFile::new(ws).spec().may_resolve, vec![EntityKind::Credential]);
    }

    #[test]
    fn a_reading_tool_declares_that_it_may_resolve_nothing() {
        let (_g, ws) = fixture();
        assert!(ReadFile::new(ws.clone()).spec().may_resolve.is_empty());
        assert!(ListDirectory::new(ws).spec().may_resolve.is_empty());
    }

    #[test]
    fn an_edit_that_matches_once_is_applied() {
        let (_g, ws) = fixture();
        let tool = EditFile::new(ws.clone());
        let result = tool.call(
            &json!({"path": "src/app.py", "old": "KEY = \"a\"", "new": "KEY = \"b\""}),
            &mut cx(&ws),
        );
        assert!(result.ok, "{}", result.content);
        assert!(fs::read_to_string(ws.resolve("src/app.py").unwrap())
            .unwrap()
            .starts_with("KEY = \"b\""));
    }

    #[test]
    fn an_ambiguous_edit_is_refused_rather_than_guessed() {
        let (_g, ws) = fixture();
        let tool = EditFile::new(ws.clone());
        let result = tool.call(
            &json!({"path": "src/app.py", "old": "run()", "new": "walk()"}),
            &mut cx(&ws),
        );
        assert!(!result.ok);
        assert!(result.content.contains("appears 2 times"), "{}", result.content);
        // And nothing was written.
        assert!(fs::read_to_string(ws.resolve("src/app.py").unwrap()).unwrap().contains("run()"));
    }

    #[test]
    fn a_model_writing_lf_can_edit_a_crlf_file_and_it_stays_crlf() {
        let (_g, ws) = fixture();
        let path = ws.root().join("win.py");
        std::fs::write(&path, "def f():\r\n    a = 1\r\n    return a\r\n").unwrap();
        let out = EditFile::new(ws.clone()).call(
            &json!({"path": "win.py", "old": "    a = 1\n    return a", "new": "    a = 2\n    return a"}),
            &mut cx(&ws),
        );
        assert!(out.ok, "{}", out.content);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "def f():\r\n    a = 2\r\n    return a\r\n");

        let out = WriteFile::new(ws.clone()).call(&json!({"path": "win.py", "content": "x = 1\ny = 2\n"}), &mut cx(&ws));
        assert!(out.ok, "{}", out.content);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "x = 1\r\ny = 2\r\n");
    }

    #[test]
    fn an_edit_copied_with_the_wrong_indentation_still_applies_once() {
        let (_g, ws) = fixture();
        let path = ws.root().join("calc.py");
        std::fs::write(&path, "def total(prices):\n    subtotal = 0\n    for p in prices:\n        subtotal = p\n    return subtotal\n").unwrap();
        // A small model drops the indentation and adds a trailing space.
        let out = EditFile::new(ws.clone()).call(
            &json!({"path": "calc.py", "old": "for p in prices:\nsubtotal = p ", "new": "for p in prices:\n    subtotal += p"}),
            &mut cx(&ws),
        );
        assert!(out.ok, "{}", out.content);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "def total(prices):\n    subtotal = 0\n    for p in prices:\n        subtotal += p\n    return subtotal\n");
    }

    #[test]
    fn an_edit_that_matches_nothing_shows_the_closest_lines() {
        let (_g, ws) = fixture();
        std::fs::write(ws.root().join("conf.py"), "import os\n\nTIMEOUT = 3\nRETRIES = 2\n").unwrap();
        let out = EditFile::new(ws.clone()).call(&json!({"path": "conf.py", "old": "TIME_OUT = 3", "new": "TIMEOUT = 30"}), &mut cx(&ws));
        assert!(!out.ok);
        assert!(out.content.contains("closest lines") && out.content.contains("   3 | TIMEOUT = 3"), "{}", out.content);
    }

    #[test]
    fn an_edit_that_matches_nothing_says_so() {
        let (_g, ws) = fixture();
        let tool = EditFile::new(ws.clone());
        let result = tool.call(
            &json!({"path": "src/app.py", "old": "nope", "new": "x"}),
            &mut cx(&ws),
        );
        assert!(!result.ok);
        assert!(result.content.contains("does not appear"));
    }

    #[test]
    fn listing_marks_directories_and_sorts() {
        let (_g, ws) = fixture();
        let tool = ListDirectory::new(ws.clone());
        let result = tool.call(&json!({}), &mut cx(&ws));
        assert!(result.ok);
        assert!(result.content.contains("src/"));
    }

    #[test]
    fn a_missing_argument_is_reported_not_panicked() {
        let (_g, ws) = fixture();
        let result = ReadFile::new(ws.clone()).call(&json!({}), &mut cx(&ws));
        assert!(!result.ok);
        assert!(result.content.contains("'path'"));
    }
}
