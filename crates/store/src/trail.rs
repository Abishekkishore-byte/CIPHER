//! Saved audit trails: `.cipher/audit/<id>.jsonl`, and beside each one its receipt chain,
//! `.cipher/audit/<id>.receipts` (blueprint §24).
//!
//! The trail is the readable record — one [`Record`] per line, what `cipher audit` and the
//! report read. The receipts file commits to the same records as a SHA-256 hash chain. Keeping
//! both lets [`check`] answer two different questions: was the chain itself edited, and does the
//! readable trail still say what the chain says. An edited trail with an untouched chain is
//! caught by the second.
//!
//! Neither file can hold a protected value: an audit event has no field that could carry one.

use std::fs;
use std::path::{Path, PathBuf};

use cipher_core::audit::{Audit, Record};
use cipher_core::receipt;
use serde::Serialize;

/// A trail id is a file name we build paths from, so it is held to a strict shape: no
/// separators, no dots, nothing a caller could use to step outside the audit directory.
pub fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn trail_path(dir: &Path, id: &str) -> PathBuf {
    dir.join(format!("{id}.jsonl"))
}

fn receipts_path(dir: &Path, id: &str) -> PathBuf {
    dir.join(format!("{id}.receipts"))
}

/// Write a session's whole trail and its receipts.
pub fn save(dir: &Path, id: &str, audit: &Audit) -> std::io::Result<()> {
    if !valid_id(id) {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "not a trail id"));
    }
    fs::write(trail_path(dir, id), audit.to_jsonl() + "\n")?;
    let receipts = receipt::issue(audit.records());
    fs::write(receipts_path(dir, id), receipt::to_jsonl(&receipts) + "\n")
}

/// The ids of every saved trail, oldest first (ids are UTC start times, or `api-<secs>-…`).
pub fn list(dir: &Path) -> Vec<String> {
    let mut ids: Vec<String> = fs::read_dir(dir)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|x| x == "jsonl"))
                .filter_map(|p| p.file_stem().map(|s| s.to_string_lossy().into_owned()))
                .filter(|id| valid_id(id))
                .collect()
        })
        .unwrap_or_default();
    ids.sort();
    ids
}

/// The records of one trail. Lines that do not parse are skipped here; [`check`] reports them.
pub fn load(dir: &Path, id: &str) -> Vec<Record> {
    if !valid_id(id) {
        return Vec::new();
    }
    fs::read_to_string(trail_path(dir, id))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect()
}

/// What [`check`] found.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "status")]
pub enum Check {
    /// The chain verifies and the readable trail matches it record for record.
    Intact { receipts: usize, head: String },
    /// The chain itself was altered: `at` is the first receipt that fails.
    Broken { at: u64, reason: String },
    /// The chain is intact but the readable trail no longer says the same thing.
    Differs { line: usize },
    /// The trail predates receipts, or its receipts file is gone.
    NoReceipts,
}

impl std::fmt::Display for Check {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Check::Intact { receipts, head } => {
                write!(f, "intact — {receipts} receipt(s), head {head}")
            }
            Check::Broken { at, reason } => write!(f, "BROKEN at receipt {at}: {reason}"),
            Check::Differs { line } => write!(
                f,
                "EDITED — the readable trail differs from its receipts at line {line}"
            ),
            Check::NoReceipts => f.write_str("no receipts (saved before receipts existed)"),
        }
    }
}

/// Verify one saved trail against its receipts.
pub fn check(dir: &Path, id: &str) -> Check {
    if !valid_id(id) {
        return Check::NoReceipts;
    }
    let Ok(text) = fs::read_to_string(receipts_path(dir, id)) else { return Check::NoReceipts };
    let receipts = match receipt::from_jsonl(&text) {
        Ok(r) => r,
        Err(b) => return Check::Broken { at: b.at, reason: b.reason.into() },
    };
    if let Err(b) = receipt::verify(&receipts) {
        return Check::Broken { at: b.at, reason: b.reason.into() };
    }
    let trail = fs::read_to_string(trail_path(dir, id)).unwrap_or_default();
    let lines: Vec<&str> = trail.lines().filter(|l| !l.trim().is_empty()).collect();
    for (i, receipt) in receipts.iter().enumerate() {
        let same = lines
            .get(i)
            .and_then(|l| serde_json::from_str::<Record>(l).ok())
            .is_some_and(|r| r == receipt.record);
        if !same {
            return Check::Differs { line: i + 1 };
        }
    }
    if lines.len() != receipts.len() {
        return Check::Differs { line: receipts.len() + 1 };
    }
    Check::Intact { receipts: receipts.len(), head: receipt::head(&receipts).to_string() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cipher_core::audit::Event;
    use cipher_core::context_ir::{EntityKind, EntityRef};

    fn audit() -> Audit {
        let mut a = Audit::new();
        a.record(Event::VaultStored { reference: EntityRef("CREDENTIAL_01".into()), kind: EntityKind::Credential });
        a.record(Event::Minimized { reference: EntityRef("PHONE_01".into()) });
        a
    }

    #[test]
    fn a_saved_trail_checks_out_and_lists() {
        let dir = tempfile::tempdir().unwrap();
        save(dir.path(), "20261008-101500", &audit()).unwrap();
        assert_eq!(list(dir.path()), vec!["20261008-101500".to_string()]);
        assert_eq!(load(dir.path(), "20261008-101500").len(), 2);
        assert!(matches!(check(dir.path(), "20261008-101500"), Check::Intact { receipts: 2, .. }));
    }

    #[test]
    fn editing_the_readable_trail_is_caught_even_with_the_chain_untouched() {
        let dir = tempfile::tempdir().unwrap();
        save(dir.path(), "s1", &audit()).unwrap();
        let p = dir.path().join("s1.jsonl");
        let edited = fs::read_to_string(&p).unwrap().replace("PHONE_01", "EMAIL_01");
        fs::write(&p, edited).unwrap();
        assert_eq!(check(dir.path(), "s1"), Check::Differs { line: 2 });

        // Dropping the last line is an edit too.
        save(dir.path(), "s2", &audit()).unwrap();
        let p = dir.path().join("s2.jsonl");
        let first = fs::read_to_string(&p).unwrap().lines().next().unwrap().to_string();
        fs::write(&p, first + "\n").unwrap();
        assert_eq!(check(dir.path(), "s2"), Check::Differs { line: 2 });
    }

    #[test]
    fn editing_the_chain_is_caught() {
        let dir = tempfile::tempdir().unwrap();
        save(dir.path(), "s1", &audit()).unwrap();
        let p = dir.path().join("s1.receipts");
        fs::write(&p, fs::read_to_string(&p).unwrap().replace("PHONE_01", "EMAIL_01")).unwrap();
        assert!(matches!(check(dir.path(), "s1"), Check::Broken { at: 2, .. }));
    }

    #[test]
    fn an_id_cannot_name_a_path() {
        for bad in ["../x", "a/b", "a.b", "", "..", "x\\y"] {
            assert!(!valid_id(bad), "{bad}");
        }
        let dir = tempfile::tempdir().unwrap();
        assert!(save(dir.path(), "../escape", &audit()).is_err());
        assert_eq!(check(dir.path(), "../escape"), Check::NoReceipts);
    }
}
