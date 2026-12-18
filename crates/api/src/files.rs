//! The owner's file operations in the console: create, rename, move, copy, delete, edit.
//!
//! Everything goes through the same [`Workspace`] the agent's tools use: a path outside the
//! project, a never-read file or a protected one (hooks, CIPHER's own policy) is refused here
//! exactly as it is for the model.
//!
//! * **Delete is reversible.** Nothing is erased: the item moves to `.cipher/trash/<when>/`,
//!   and `POST /files/restore` puts it back.
//! * **Editing never exposes or corrupts a secret.** `POST /files/edit` returns the text with
//!   every detected secret replaced by a reference (`CREDENTIAL_01`). The real values stay in an
//!   edit vault on the server, for that edit only. `POST /files/save` restores them before
//!   writing, so a key the page never saw is written back exactly. A file that changed on disk
//!   since it was opened is not overwritten (409) unless the save says so.
//! * **Every operation is recorded** in `.cipher/activity.log`: what was done to which path,
//!   and when. Never contents.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use cipher_core::secrets::Custom;
use cipher_core::vault::Vault;
use cipher_tools::Workspace;
use serde_json::{json, Value};

use crate::gateway::coded;

/// The largest file the editor opens.
const MAX_EDIT: usize = 1024 * 1024;
/// Edits nobody saved are forgotten after this long, with their vaults.
const EDIT_TTL: Duration = Duration::from_secs(60 * 60);
const MAX_EDITS: usize = 32;

pub(crate) struct Edit {
    rel: String,
    vault: Vault,
    original: Vec<u8>,
    opened: Instant,
}

#[derive(Default)]
pub(crate) struct Edits(Mutex<HashMap<String, Edit>>);

fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn new_id() -> String {
    let mut b = [0u8; 12];
    let _ = getrandom::getrandom(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn refused(e: impl std::fmt::Display) -> (u16, Value) {
    coded(403, "forbidden", format!("not allowed: {e}"))
}

fn path_arg<'a>(body: &'a Value, key: &str) -> Result<&'a str, (u16, Value)> {
    body.get(key)
        .and_then(Value::as_str)
        .map(|p| p.trim().trim_matches('/'))
        .filter(|p| !p.is_empty() && *p != ".")
        .ok_or_else(|| coded(400, "invalid_request", format!("\"{key}\" is a path inside the project")))
}

/// A path that may be written, and that does not exist yet (its parent must). `resolve`
/// requires the path to exist, so the parent is resolved and the name checked on its own.
fn new_path(ws: &Workspace, rel: &str) -> Result<PathBuf, (u16, Value)> {
    let (parent, name) = match rel.rsplit_once('/') {
        Some((p, n)) => (p, n),
        None => ("", rel),
    };
    if name.is_empty() || name == "." || name == ".." || name.contains(['\\', ':', '*', '?', '"', '<', '>', '|']) {
        return Err(coded(400, "invalid_request", format!("'{name}' is not a usable name")));
    }
    let dir = ws.resolve(if parent.is_empty() { "." } else { parent }).map_err(refused)?;
    if !dir.is_dir() {
        return Err(coded(404, "not_found", format!("there is no folder '{parent}'")));
    }
    let full = dir.join(name);
    let shown = ws.display(&full);
    if ws.is_protected(&shown) {
        return Err(refused(format!("{shown} is protected")));
    }
    if ws.is_denied(&shown) {
        return Err(refused(format!("{shown} is never read")));
    }
    if full.symlink_metadata().is_ok() {
        return Err(coded(409, "conflict", format!("{shown} already exists")));
    }
    Ok(full)
}

/// An existing path that may be changed.
fn existing(ws: &Workspace, rel: &str) -> Result<PathBuf, (u16, Value)> {
    let path = ws.resolve_write(rel).map_err(refused)?;
    if ws.is_denied(&ws.display(&path)) {
        return Err(refused(format!("{rel} is never read")));
    }
    if path == ws.root() {
        return Err(refused("the project folder itself"));
    }
    if ws.display(&path).starts_with(".cipher") || ws.display(&path).starts_with(".git") {
        return Err(refused("CIPHER's and git's own folders are not changed from here"));
    }
    Ok(path)
}

/// One line per operation in `.cipher/activity.log`. Paths and kinds only.
fn record(ws: &Workspace, op: &str, detail: Value) {
    let dir = ws.root().join(".cipher");
    if fs::create_dir_all(&dir).is_ok() {
        if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(dir.join("activity.log")) {
            use std::io::Write;
            let _ = writeln!(f, "{}", json!({"at": now_secs(), "op": op, "by": "owner (console)", "detail": detail}));
        }
    }
}

fn copy_dir(from: &Path, to: &Path) -> std::io::Result<u64> {
    fs::create_dir(to)?;
    let mut n = 0;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_symlink() {
            continue;
        }
        let target = to.join(entry.file_name());
        if kind.is_dir() {
            n += copy_dir(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), target)?;
            n += 1;
        }
    }
    Ok(n)
}

fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension(format!("{}.cipher-save", path.extension().and_then(|e| e.to_str()).unwrap_or("")));
    fs::write(&tmp, bytes)?;
    fs::rename(&tmp, path)
}

pub(crate) fn create(ws: &Workspace, body: &Value) -> (u16, Value) {
    let rel = match path_arg(body, "path") { Ok(r) => r, Err(e) => return e };
    let path = match new_path(ws, rel) { Ok(p) => p, Err(e) => return e };
    let dir = body.get("dir").and_then(Value::as_bool).unwrap_or(false);
    let made = if dir {
        fs::create_dir(&path)
    } else {
        let content = body.get("content").and_then(Value::as_str).unwrap_or("");
        if content.len() > MAX_EDIT {
            return coded(413, "payload_too_large", "a new file is at most 1 MB");
        }
        fs::write(&path, content)
    };
    match made {
        Ok(()) => {
            let shown = ws.display(&path);
            record(ws, if dir { "create_folder" } else { "create_file" }, json!({"path": shown}));
            (200, json!({"path": shown, "dir": dir}))
        }
        Err(e) => coded(500, "storage_error", format!("could not create it: {e}")),
    }
}

pub(crate) fn rename(ws: &Workspace, body: &Value) -> (u16, Value) {
    let (from, to) = match (path_arg(body, "from"), path_arg(body, "to")) {
        (Ok(f), Ok(t)) => (f, t),
        (Err(e), _) | (_, Err(e)) => return e,
    };
    let src = match existing(ws, from) { Ok(p) => p, Err(e) => return e };
    let dst = match new_path(ws, to) { Ok(p) => p, Err(e) => return e };
    if dst.starts_with(&src) {
        return coded(400, "invalid_request", "a folder cannot move into itself");
    }
    match fs::rename(&src, &dst) {
        Ok(()) => {
            record(ws, "move", json!({"from": ws.display(&src), "to": ws.display(&dst)}));
            (200, json!({"from": from, "to": ws.display(&dst)}))
        }
        Err(e) => coded(500, "storage_error", format!("could not move it: {e}")),
    }
}

pub(crate) fn copy(ws: &Workspace, body: &Value) -> (u16, Value) {
    let (from, to) = match (path_arg(body, "from"), path_arg(body, "to")) {
        (Ok(f), Ok(t)) => (f, t),
        (Err(e), _) | (_, Err(e)) => return e,
    };
    let src = match ws.resolve(from) { Ok(p) => p, Err(e) => return refused(e) };
    if ws.is_denied(&ws.display(&src)) {
        return refused(format!("{from} is never read"));
    }
    let dst = match new_path(ws, to) { Ok(p) => p, Err(e) => return e };
    if dst.starts_with(&src) {
        return coded(400, "invalid_request", "a folder cannot be copied into itself");
    }
    let done = if src.is_dir() { copy_dir(&src, &dst) } else { fs::copy(&src, &dst).map(|_| 1) };
    match done {
        Ok(files) => {
            record(ws, "copy", json!({"from": ws.display(&src), "to": ws.display(&dst), "files": files}));
            (200, json!({"from": from, "to": ws.display(&dst), "files": files}))
        }
        Err(e) => coded(500, "storage_error", format!("could not copy it: {e}")),
    }
}

/// Move to `.cipher/trash/<time>/<path>`: reversible.
pub(crate) fn delete(ws: &Workspace, body: &Value) -> (u16, Value) {
    let rel = match path_arg(body, "path") { Ok(r) => r, Err(e) => return e };
    let src = match existing(ws, rel) { Ok(p) => p, Err(e) => return e };
    let shown = ws.display(&src);
    let stamp = format!("{}-{}", now_secs(), &new_id()[..6]);
    let dst = ws.root().join(".cipher").join("trash").join(&stamp).join(&shown);
    if let Some(parent) = dst.parent() {
        if let Err(e) = fs::create_dir_all(parent) {
            return coded(500, "storage_error", format!("could not make the trash folder: {e}"));
        }
    }
    match fs::rename(&src, &dst) {
        Ok(()) => {
            let trash = format!("{stamp}/{shown}");
            record(ws, "delete", json!({"path": shown, "trash": trash}));
            (200, json!({"path": shown, "trash": trash, "reversible": true}))
        }
        Err(e) => coded(500, "storage_error", format!("could not move it to the trash: {e}")),
    }
}

/// Put a deleted item back where it was, if that place is free.
pub(crate) fn restore(ws: &Workspace, body: &Value) -> (u16, Value) {
    let Some(trash) = body.get("trash").and_then(Value::as_str) else { return coded(400, "invalid_request", "\"trash\" is required") };
    let Some((stamp, rel)) = trash.split_once('/') else { return coded(400, "invalid_request", "not a trash entry") };
    if stamp.contains("..") || rel.split('/').any(|s| s == ".." || s.is_empty()) || stamp.contains(['/', '\\']) {
        return coded(400, "invalid_request", "not a trash entry");
    }
    let src = ws.root().join(".cipher").join("trash").join(stamp).join(rel);
    if src.symlink_metadata().is_err() {
        return coded(404, "not_found", "nothing like that is in the trash");
    }
    let dst = match new_path(ws, rel) { Ok(p) => p, Err(e) => return e };
    match fs::rename(&src, &dst) {
        Ok(()) => {
            record(ws, "restore", json!({"path": rel}));
            (200, json!({"path": rel}))
        }
        Err(e) => coded(500, "storage_error", format!("could not restore it: {e}")),
    }
}

/// Open a file for editing: its text with secrets as references, and an edit id.
pub(crate) fn edit(ws: &Workspace, patterns: &[Custom], edits: &Edits, body: &Value) -> (u16, Value) {
    let rel = match path_arg(body, "path") { Ok(r) => r, Err(e) => return e };
    let path = match existing(ws, rel) { Ok(p) => p, Err(e) => return e };
    if !path.is_file() {
        return coded(400, "invalid_request", "only a file can be edited");
    }
    let bytes = match fs::read(&path) {
        Ok(b) => b,
        Err(e) => return coded(500, "storage_error", format!("could not read it: {e}")),
    };
    if bytes.len() > MAX_EDIT {
        return coded(413, "payload_too_large", "files over 1 MB are not edited here");
    }
    if bytes.iter().take(8192).any(|b| *b == 0) {
        return coded(400, "invalid_request", "a binary file cannot be edited here");
    }
    let Ok(text) = String::from_utf8(bytes.clone()) else { return coded(400, "invalid_request", "the file is not UTF-8 text") };
    let mut vault = Vault::new();
    let protected = cipher_core::output::protect_with(&text, &mut vault, patterns);
    let id = new_id();
    let references = vault.len();
    let mut all = edits.0.lock().unwrap();
    all.retain(|_, e| e.opened.elapsed() < EDIT_TTL);
    if all.len() >= MAX_EDITS {
        if let Some(oldest) = all.iter().min_by_key(|(_, e)| e.opened).map(|(k, _)| k.clone()) {
            all.remove(&oldest);
        }
    }
    all.insert(id.clone(), Edit { rel: ws.display(&path), vault, original: bytes, opened: Instant::now() });
    (200, json!({"edit": id, "path": ws.display(&path), "text": protected.text, "references": references}))
}

/// Save an edit: references become the real values again, then the file is written.
pub(crate) fn save(ws: &Workspace, edits: &Edits, body: &Value) -> (u16, Value) {
    let Some(id) = body.get("edit").and_then(Value::as_str) else { return coded(400, "invalid_request", "\"edit\" is required") };
    let Some(text) = body.get("text").and_then(Value::as_str) else { return coded(400, "invalid_request", "\"text\" is required") };
    if text.len() > MAX_EDIT * 2 {
        return coded(413, "payload_too_large", "the text is too large");
    }
    let force = body.get("force").and_then(Value::as_bool).unwrap_or(false);
    let mut all = edits.0.lock().unwrap();
    let Some(edit) = all.get(id) else { return coded(404, "not_found", "this edit has expired; open the file again") };
    let path = match existing(ws, &edit.rel) { Ok(p) => p, Err(e) => return e };
    let now = fs::read(&path).unwrap_or_default();
    if now != edit.original && !force {
        return coded(409, "conflict", format!("{} changed on disk since you opened it; reopen it, or save with \"force\"", edit.rel));
    }
    let real = cipher_core::output::rehydrate(text, &edit.vault);
    if let Err(e) = write_atomic(&path, real.as_bytes()) {
        return coded(500, "storage_error", format!("could not save it: {e}"));
    }
    let rel = edit.rel.clone();
    let bytes = real.len();
    // The edit stays open (a second save is normal); its baseline is what was just written.
    if let Some(e) = all.get_mut(id) {
        e.original = real.into_bytes();
    }
    drop(all);
    record(ws, "save", json!({"path": rel, "bytes": bytes}));
    (200, json!({"path": rel, "bytes": bytes}))
}

/// Show a file or folder in Windows Explorer (or the platform's file manager).
pub(crate) fn reveal(ws: &Workspace, body: &Value) -> (u16, Value) {
    let rel = body.get("path").and_then(Value::as_str).unwrap_or(".");
    let path = match ws.resolve(if rel.trim().is_empty() { "." } else { rel }) { Ok(p) => p, Err(e) => return refused(e) };
    #[cfg(windows)]
    let launched = std::process::Command::new("explorer").arg(format!("/select,{}", path.display())).spawn();
    #[cfg(target_os = "macos")]
    let launched = std::process::Command::new("open").arg("-R").arg(&path).spawn();
    #[cfg(not(any(windows, target_os = "macos")))]
    let launched = std::process::Command::new("xdg-open").arg(path.parent().unwrap_or(&path)).spawn();
    match launched {
        Ok(_) => (200, json!({"revealed": ws.display(&path)})),
        Err(e) => coded(500, "internal", format!("could not open the file manager: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn project() -> (tempfile::TempDir, Workspace) {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("config.py"), "API_KEY = \"sk-live-4f8a2bd91c7e5506\"\nTIMEOUT = 3\n").unwrap();
        fs::create_dir(dir.path().join("src")).unwrap();
        fs::write(dir.path().join("src/a.txt"), "a").unwrap();
        let ws = Workspace::new(dir.path()).unwrap();
        (dir, ws)
    }

    #[test]
    fn an_edit_shows_references_and_saves_the_real_value_back() {
        let (dir, ws) = project();
        let edits = Edits::default();
        let (s, opened) = edit(&ws, &[], &edits, &json!({"path": "config.py"}));
        assert_eq!(s, 200);
        let text = opened["text"].as_str().unwrap();
        assert!(!text.contains("sk-live-4f8a2bd91c7e5506") && text.contains("CREDENTIAL_01"), "{text}");
        let changed = text.replace("TIMEOUT = 3", "TIMEOUT = 30");
        let (s, _) = save(&ws, &edits, &json!({"edit": opened["edit"], "text": changed}));
        assert_eq!(s, 200);
        let on_disk = fs::read_to_string(dir.path().join("config.py")).unwrap();
        assert_eq!(on_disk, "API_KEY = \"sk-live-4f8a2bd91c7e5506\"\nTIMEOUT = 30\n", "the key survives the round trip");
    }

    #[test]
    fn a_file_changed_on_disk_is_not_overwritten_without_force() {
        let (dir, ws) = project();
        let edits = Edits::default();
        let (_, opened) = edit(&ws, &[], &edits, &json!({"path": "src/a.txt"}));
        fs::write(dir.path().join("src/a.txt"), "changed elsewhere").unwrap();
        let (s, _) = save(&ws, &edits, &json!({"edit": opened["edit"], "text": "mine"}));
        assert_eq!(s, 409);
        let (s, _) = save(&ws, &edits, &json!({"edit": opened["edit"], "text": "mine", "force": true}));
        assert_eq!(s, 200);
        assert_eq!(fs::read_to_string(dir.path().join("src/a.txt")).unwrap(), "mine");
    }

    #[test]
    fn delete_goes_to_the_trash_and_comes_back() {
        let (dir, ws) = project();
        let (s, r) = delete(&ws, &json!({"path": "src"}));
        assert_eq!(s, 200);
        assert!(!dir.path().join("src").exists());
        let (s, _) = restore(&ws, &json!({"trash": r["trash"]}));
        assert_eq!(s, 200);
        assert_eq!(fs::read_to_string(dir.path().join("src/a.txt")).unwrap(), "a");
        let log = fs::read_to_string(dir.path().join(".cipher/activity.log")).unwrap();
        assert!(log.contains("\"delete\"") && log.contains("\"restore\"") && !log.contains("sk-live"));
    }

    #[test]
    fn nothing_leaves_the_project_or_touches_protected_files() {
        let (dir, ws) = project();
        fs::create_dir_all(dir.path().join(".git/hooks")).unwrap();
        assert_eq!(create(&ws, &json!({"path": "../escape.txt"})).0, 403);
        assert_eq!(create(&ws, &json!({"path": "src/../../x"})).0, 403);
        assert_eq!(create(&ws, &json!({"path": ".git/hooks/pre-commit", "content": "evil"})).0, 403);
        assert_eq!(delete(&ws, &json!({"path": ".cipher"})).0, 403);
        assert_eq!(rename(&ws, &json!({"from": "config.py", "to": "src/a.txt"})).0, 409, "no silent overwrite");
        assert_eq!(rename(&ws, &json!({"from": "src", "to": "src/inner"})).0, 400);
        assert_eq!(copy(&ws, &json!({"from": "src", "to": "src2"})).0, 200);
        assert!(dir.path().join("src2/a.txt").exists());
        assert_eq!(create(&ws, &json!({"path": "notes/new.md"})).0, 404, "no folders made implicitly");
        assert_eq!(create(&ws, &json!({"path": "new.md", "content": "# hi"})).0, 200);
        assert_eq!(create(&ws, &json!({"path": "new.md"})).0, 409);
    }
}
