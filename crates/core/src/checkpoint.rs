//! Checkpoints: every file a tool changes can be put back.
//!
//! Before `write_file` or `edit_file` changes a file, what was there is recorded in the session's
//! [`Journal`]: the previous contents (or that there was no file), and a hash of what the tool
//! wrote. Undo puts the previous contents back — but only while the file still holds exactly what
//! the tool wrote. A file someone changed since is not overwritten: undo refuses and says so,
//! because the owner's own later edit is worth more than an undo.
//!
//! The journal holds real file contents, secrets included, so it lives where the session's other
//! real values live: in memory, and in the session file sealed with the vault key. It never
//! reaches a model, and what the console and API show of it is paths, tools and times only.
//!
//! What it does not cover: changes a shell command makes. A command can touch any number of files
//! in ways no tool call describes; for those, git is the record (the Changes panel and
//! `git diff`), and the sandbox bounds where they can happen.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Component, Path};

/// The largest file whose previous contents are kept. A change to a larger file is still made;
/// it is recorded as one that cannot be undone.
pub const MAX_KEPT_BYTES: usize = 4 * 1024 * 1024;

/// One change a tool made to one file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Change {
    pub id: u64,
    /// Unix seconds.
    pub at: u64,
    pub tool: String,
    /// Workspace-relative, `/`-separated.
    pub path: String,
    /// The file before the change; `None` when the tool created it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    before: Option<Vec<u8>>,
    /// Whether `before` could be kept (the file was not too large).
    pub undoable: bool,
    /// SHA-256 of what the tool wrote, hex.
    after_sha: String,
    /// What the tool wrote, kept once the change is undone so it can be redone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    after: Option<Vec<u8>>,
}

impl Change {
    /// Whether the change created the file.
    pub fn created(&self) -> bool {
        self.undoable && self.before.is_none()
    }
}

/// What the console and API show of a change: never its contents.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Summary {
    pub id: u64,
    pub at: u64,
    pub tool: String,
    pub path: String,
    pub created: bool,
    pub undoable: bool,
}

impl From<&Change> for Summary {
    fn from(c: &Change) -> Self {
        Summary { id: c.id, at: c.at, tool: c.tool.clone(), path: c.path.clone(), created: c.created(), undoable: c.undoable }
    }
}

/// A session's changes, newest last, and the ones undone (which redo can apply again).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Journal {
    done: Vec<Change>,
    undone: Vec<Change>,
    next: u64,
}

fn sha(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// A journal path, checked again before anything is written: relative, inside the root.
fn target(root: &Path, rel: &str) -> Result<std::path::PathBuf, String> {
    let p = Path::new(rel);
    if p.is_absolute() || p.components().any(|c| !matches!(c, Component::Normal(_) | Component::CurDir)) {
        return Err(format!("{rel} is not a path inside the project"));
    }
    Ok(root.join(p))
}

impl Journal {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a change about to be made, or just made: `before` is the file as it was (`None` if
    /// it did not exist), `after` what the tool wrote. A new change clears what could be redone.
    pub fn record(&mut self, tool: &str, path: &str, before: Option<Vec<u8>>, after: &[u8]) {
        self.next += 1;
        let undoable = before.as_ref().map_or(true, |b| b.len() <= MAX_KEPT_BYTES);
        self.done.push(Change {
            id: self.next,
            at: now(),
            tool: tool.to_string(),
            path: path.to_string(),
            before: if undoable { before } else { None },
            undoable,
            after_sha: sha(after),
            after: None,
        });
        self.undone.clear();
    }

    /// Every change, oldest first, without contents.
    pub fn list(&self) -> Vec<Summary> {
        self.done.iter().map(Summary::from).collect()
    }

    /// How many changes can be redone.
    pub fn redoable(&self) -> usize {
        self.undone.len()
    }

    pub fn is_empty(&self) -> bool {
        self.done.is_empty()
    }

    /// Put back the file the latest change touched. Refused, and nothing written, when the file
    /// no longer holds what the tool wrote, or when its previous contents were too large to keep.
    pub fn undo(&mut self, root: &Path) -> Result<Summary, String> {
        let Some(change) = self.done.last() else { return Err("there is nothing to undo".into()) };
        if !change.undoable {
            return Err(format!("{} was too large to keep a copy of, so this change cannot be undone", change.path));
        }
        let path = target(root, &change.path)?;
        let now_bytes = std::fs::read(&path).ok();
        if now_bytes.as_deref().map(sha).as_deref() != Some(change.after_sha.as_str()) {
            return Err(format!(
                "{} has changed since {} wrote it, so undo would overwrite that later change; nothing was undone",
                change.path, change.tool
            ));
        }
        match &change.before {
            Some(bytes) => std::fs::write(&path, bytes).map_err(|e| format!("{}: {e}", change.path))?,
            None => std::fs::remove_file(&path).map_err(|e| format!("{}: {e}", change.path))?,
        }
        let mut change = self.done.pop().expect("checked above");
        change.after = now_bytes;
        let summary = Summary::from(&change);
        self.undone.push(change);
        Ok(summary)
    }

    /// Apply the latest undone change again, if the file is still as undo left it.
    pub fn redo(&mut self, root: &Path) -> Result<Summary, String> {
        let Some(change) = self.undone.last() else { return Err("there is nothing to redo".into()) };
        let path = target(root, &change.path)?;
        let current = std::fs::read(&path).ok();
        if current != change.before {
            return Err(format!("{} has changed since it was undone; nothing was redone", change.path));
        }
        let after = change.after.clone().ok_or_else(|| format!("the contents for {} were not kept", change.path))?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        std::fs::write(&path, &after).map_err(|e| format!("{}: {e}", change.path))?;
        let mut change = self.undone.pop().expect("checked above");
        change.after = None;
        let summary = Summary::from(&change);
        self.done.push(change);
        Ok(summary)
    }

    /// Undo every change back to (but not including) change `id`, newest first. Stops at the
    /// first change that cannot be undone and reports how far it got.
    pub fn rewind_to(&mut self, root: &Path, id: u64) -> Result<Vec<Summary>, (Vec<Summary>, String)> {
        let mut undone = Vec::new();
        while self.done.last().is_some_and(|c| c.id > id) {
            match self.undo(root) {
                Ok(s) => undone.push(s),
                Err(e) => return Err((undone, e)),
            }
        }
        Ok(undone)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn an_edit_is_undone_and_redone() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("app.py");
        fs::write(&file, "x = 1\n").unwrap();
        let mut j = Journal::new();
        j.record("edit_file", "app.py", Some(b"x = 1\n".to_vec()), b"x = 2\n");
        fs::write(&file, "x = 2\n").unwrap();

        let s = j.undo(dir.path()).unwrap();
        assert_eq!((s.path.as_str(), s.tool.as_str()), ("app.py", "edit_file"));
        assert_eq!(fs::read_to_string(&file).unwrap(), "x = 1\n");
        assert_eq!(j.redoable(), 1);
        j.redo(dir.path()).unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), "x = 2\n");
        assert!(j.redo(dir.path()).is_err(), "nothing left to redo");
    }

    #[test]
    fn undoing_a_created_file_removes_it() {
        let dir = tempfile::tempdir().unwrap();
        let mut j = Journal::new();
        fs::write(dir.path().join("new.txt"), "hello").unwrap();
        j.record("write_file", "new.txt", None, b"hello");
        assert!(j.list()[0].created);
        j.undo(dir.path()).unwrap();
        assert!(!dir.path().join("new.txt").exists());
    }

    #[test]
    fn a_file_changed_since_is_not_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("app.py");
        let mut j = Journal::new();
        j.record("write_file", "app.py", Some(b"old".to_vec()), b"agent");
        fs::write(&file, "the owner's own later edit").unwrap();
        let err = j.undo(dir.path()).unwrap_err();
        assert!(err.contains("changed since"), "{err}");
        assert_eq!(fs::read_to_string(&file).unwrap(), "the owner's own later edit");
        assert_eq!(j.list().len(), 1, "the change stays recorded");
    }

    #[test]
    fn rewinding_undoes_newest_first_and_a_new_change_clears_redo() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("a.txt");
        let mut j = Journal::new();
        for (before, after) in [(None, "1"), (Some("1"), "2"), (Some("2"), "3")] {
            fs::write(&file, after).unwrap();
            j.record("write_file", "a.txt", before.map(|b: &str| b.as_bytes().to_vec()), after.as_bytes());
        }
        let undone = j.rewind_to(dir.path(), 1).unwrap();
        assert_eq!(undone.iter().map(|s| s.id).collect::<Vec<_>>(), vec![3, 2]);
        assert_eq!(fs::read_to_string(&file).unwrap(), "1");
        fs::write(&file, "x").unwrap();
        j.record("write_file", "a.txt", Some(b"1".to_vec()), b"x");
        assert_eq!(j.redoable(), 0);
    }

    #[test]
    fn a_journal_path_cannot_leave_the_project() {
        let dir = tempfile::tempdir().unwrap();
        let mut j = Journal::new();
        j.record("write_file", "../outside.txt", None, b"x");
        assert!(j.undo(dir.path()).unwrap_err().contains("not a path inside"));
    }

    #[test]
    fn the_journal_survives_serialization_and_summaries_hold_no_contents() {
        let mut j = Journal::new();
        j.record("write_file", "a.txt", Some(b"API_KEY=sk-live-secret".to_vec()), b"x");
        let back: Journal = serde_json::from_str(&serde_json::to_string(&j).unwrap()).unwrap();
        assert_eq!(back, j);
        let shown = serde_json::to_string(&j.list()).unwrap();
        assert!(!shown.contains("sk-live"), "{shown}");
    }
}
