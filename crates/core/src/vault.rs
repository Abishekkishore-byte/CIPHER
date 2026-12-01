//! The pseudonym vault — the re-hydration boundary.
//!
//! This is what keeps the system from being *secure but useless*. The model and any remote
//! service see `PERSON_01` and `ACCOUNT_02`; they can reason and plan over those refs but can
//! never learn what they stand for. When a plan finally has to *act* — send the money, book
//! with Ravi — a **privileged, local, trusted tool** asks the vault to resolve the refs back
//! to their real values, inside the device, at the last possible moment.
//!
//! So secrets are handled by tools, not reasoned over by models. The vault is the only place
//! ref-to-value lives, it never leaves the device, and resolution is an explicit, auditable
//! call rather than something that leaks by default.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::context_ir::{EntityKind, EntityRef};

/// A raw value pulled out of input, kept out of the IR. Held here and nowhere else.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawValue {
    pub kind: EntityKind,
    pub value: String,
}

/// Device-local ref -> raw value map. Mints stable per-value refs so the same person
/// mentioned twice in one input gets one ref, and reverses them only on explicit request.
#[derive(Default)]
pub struct Vault {
    forward: HashMap<EntityRef, RawValue>,
    // value+kind -> ref, so a repeated mention reuses its ref rather than minting a new one.
    seen: HashMap<(String, String), EntityRef>,
    counters: HashMap<String, usize>,
}

impl Vault {
    pub fn new() -> Self {
        Self::default()
    }

    /// Store a raw value and get back the opaque ref that stands in for it everywhere else.
    /// Idempotent per (kind, value): "Ravi ... Ravi" yields one `PERSON_01`.
    pub fn intern(&mut self, kind: EntityKind, value: &str) -> EntityRef {
        let key = (kind.tag(), value.to_string());
        if let Some(existing) = self.seen.get(&key) {
            return existing.clone();
        }
        let tag = kind.tag();
        let n = self.counters.entry(tag.clone()).or_insert(0);
        *n += 1;
        let reference = EntityRef(format!("{tag}_{n:02}"));
        self.forward.insert(
            reference.clone(),
            RawValue { kind, value: value.to_string() },
        );
        self.seen.insert(key, reference.clone());
        reference
    }

    /// Forget what a ref stands for. The ref is never minted again for another value, so a
    /// transcript that mentions it can never come to mean something else; it simply no longer
    /// resolves. Returns whether there was anything to forget.
    pub fn forget(&mut self, reference: &EntityRef) -> bool {
        let Some(raw) = self.forward.remove(reference) else { return false };
        self.seen.remove(&(raw.kind.tag(), raw.value));
        true
    }

    /// Resolve a ref back to its raw value. This is the privileged operation — the only way
    /// out of the vault — and callers of it are, by design, local trusted tools at the moment
    /// of action, never the model.
    pub fn resolve(&self, reference: &EntityRef) -> Option<&RawValue> {
        self.forward.get(reference)
    }

    /// Every value the vault holds, for re-recognising one that turns up again in a later
    /// tool's output. Privileged in exactly the way [`Vault::resolve`] is — the only callers
    /// are inside the boundary, and the reason it exists is to *widen* protection: a key seen
    /// once in a config file is caught again in a stack trace instead of leaking there.
    pub fn known_values(&self) -> Vec<(EntityKind, String)> {
        self.forward.values().map(|v| (v.kind.clone(), v.value.clone())).collect()
    }

    /// The ref standing for a value the vault already holds, if it holds it. Used by the
    /// boundary check to name *which* value was about to leak without putting the value in
    /// the error.
    pub fn reference_for(&self, kind: &EntityKind, value: &str) -> Option<EntityRef> {
        self.seen.get(&(kind.tag(), value.to_string())).cloned()
    }

    /// How many secrets are currently held — telemetry that reveals nothing about them.
    pub fn len(&self) -> usize {
        self.forward.len()
    }

    pub fn is_empty(&self) -> bool {
        self.forward.is_empty()
    }

    /// Every entry, for sealing into an encrypted session file. The most privileged call on
    /// this type: the only caller is `cipher-store`, which encrypts the result and wipes it.
    pub fn export(&self) -> Vec<Entry> {
        let mut entries: Vec<Entry> = self
            .forward
            .iter()
            .map(|(reference, raw)| Entry {
                reference: reference.clone(),
                kind: raw.kind.clone(),
                value: raw.value.clone(),
            })
            .collect();
        entries.sort_by(|a, b| a.reference.0.cmp(&b.reference.0));
        entries
    }

    /// Rebuild a vault from [`Vault::export`]. Counters continue from the highest ref of each
    /// kind, so a value first seen after a resume never reuses a ref that already means
    /// something in the conversation history.
    pub fn import(entries: &[Entry]) -> Self {
        let mut vault = Vault::new();
        for e in entries {
            let tag = e.kind.tag();
            if let Some(n) = e
                .reference
                .0
                .rsplit_once('_')
                .and_then(|(_, n)| n.parse::<usize>().ok())
            {
                let c = vault.counters.entry(tag.clone()).or_insert(0);
                *c = (*c).max(n);
            }
            vault.forward.insert(
                e.reference.clone(),
                RawValue { kind: e.kind.clone(), value: e.value.clone() },
            );
            vault.seen.insert((tag, e.value.clone()), e.reference.clone());
        }
        vault
    }
}

/// One vault entry in transit to or from encrypted storage. Wiped when dropped.
#[derive(Clone, Serialize, Deserialize)]
pub struct Entry {
    pub reference: EntityRef,
    pub kind: EntityKind,
    pub value: String,
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

impl std::fmt::Debug for Entry {
    /// Never prints the value — an `Entry` in a panic message or a debug log is exactly how a
    /// secret ends up in a CI transcript.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Entry({} {}, {} bytes)", self.reference, self.kind.tag(), self.value.len())
    }
}

/// Values are overwritten when a vault goes out of scope, rather than left in freed memory
/// for the allocator to hand to the next caller.
///
/// Best-effort, and stated as such: this wipes the vault's *own* copies. Values that were
/// cloned out of it — into a tool's arguments, a file buffer, a `known_values()` result —
/// live wherever those copies live, and Rust gives no guarantee against earlier
/// reallocations having left bytes behind.
impl Drop for Vault {
    fn drop(&mut self) {
        for (_, mut raw) in self.forward.drain() {
            raw.value.zeroize();
        }
        for ((_, mut value), _) in self.seen.drain() {
            value.zeroize();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_exported_vault_imports_to_the_same_refs() {
        let mut a = Vault::new();
        let key = a.intern(EntityKind::Credential, "sk-live-4f8a2bd91c7e5506");
        let who = a.intern(EntityKind::Person, "Ravi");
        let b = Vault::import(&a.export());
        assert_eq!(b.resolve(&key).unwrap().value, "sk-live-4f8a2bd91c7e5506");
        assert_eq!(b.resolve(&who).unwrap().value, "Ravi");
        assert_eq!(b.reference_for(&EntityKind::Person, "Ravi"), Some(who));
    }

    #[test]
    fn numbering_continues_after_an_import_instead_of_reusing_a_ref() {
        let mut a = Vault::new();
        a.intern(EntityKind::Credential, "first-secret-aaaa");
        a.intern(EntityKind::Credential, "second-secret-bbbb");
        let mut b = Vault::import(&a.export());
        let next = b.intern(EntityKind::Credential, "third-secret-cccc");
        assert_eq!(next.0, "CREDENTIAL_03", "CREDENTIAL_01/02 already mean something");
        // And a value seen before the resume keeps its old ref.
        assert_eq!(b.intern(EntityKind::Credential, "first-secret-aaaa").0, "CREDENTIAL_01");
    }

    #[test]
    fn an_entry_never_prints_its_value() {
        let e = Entry {
            reference: EntityRef("CREDENTIAL_01".into()),
            kind: EntityKind::Credential,
            value: "sk-live-4f8a2bd91c7e5506".into(),
        };
        let shown = format!("{e:?}");
        assert!(!shown.contains("sk-live"), "{shown}");
        assert!(shown.contains("CREDENTIAL_01"));
    }
}
