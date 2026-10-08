//! The Intent Lock (blueprint §15) and the structured half of the Semantic Action Firewall
//! (§16).
//!
//! The owner's request is turned into a lock **once**, before any model sees anything, and is
//! never mutable afterwards: [`IntentLockBuilder::seal`] consumes the builder and the sealed
//! [`IntentLock`] has no `&mut self` method. Every tool call the agent then proposes is checked
//! against it, *in addition to* the capability gate. That is the difference §16 draws between
//! authentication and authorisation: a model can hold a perfectly valid grant over
//! `ACCOUNT_01` and still be refused, because exporting the account is not what the owner
//! asked for.
//!
//! What the lock can express, all of it checked deterministically:
//!
//! * **allowed actions** — the tools this intent covers; everything else is refused
//!   (default-deny),
//! * **forbidden actions** — refused even if also listed as allowed, so a forbidden list
//!   written by policy cannot be undone by a permissive allow list,
//! * **bound references** — the only protected values the run may act on. A model that
//!   introduces a second beneficiary (`PERSON_02`) is refused, not trusted,
//! * **pinned arguments** — an argument of an action must be exactly a given ref. "Transfer
//!   AMOUNT_01" cannot become "transfer 30000": the amount argument must *be* `AMOUNT_01`.
//!
//! What it cannot do yet is compare *meaning* — "verify the beneficiary" vs a call that
//! happens to be named `verify` but does something else. That needs a model and is out of
//! scope (see BLUEPRINT.md, implementation notes); the lock is the enforceable floor under it.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::context_ir::EntityRef;
use crate::rights::Purpose;

/// The owner's intent, sealed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct IntentLock {
    purpose: Purpose,
    allowed: BTreeSet<String>,
    forbidden: BTreeSet<String>,
    /// `None` means the lock does not restrict which protected values may be acted on.
    bound: Option<BTreeSet<EntityRef>>,
    /// action -> argument -> the ref it must equal.
    pinned: BTreeMap<String, BTreeMap<String, EntityRef>>,
    #[serde(skip)]
    fingerprint: String,
}

/// Build a lock. Nothing is enforced until it is sealed.
#[derive(Clone, Debug)]
pub struct IntentLockBuilder {
    purpose: Purpose,
    allowed: BTreeSet<String>,
    forbidden: BTreeSet<String>,
    bound: Option<BTreeSet<EntityRef>>,
    pinned: BTreeMap<String, BTreeMap<String, EntityRef>>,
}

impl IntentLock {
    pub fn builder(purpose: Purpose) -> IntentLockBuilder {
        IntentLockBuilder {
            purpose,
            allowed: BTreeSet::new(),
            forbidden: BTreeSet::new(),
            bound: None,
            pinned: BTreeMap::new(),
        }
    }

    pub fn purpose(&self) -> &Purpose {
        &self.purpose
    }

    /// SHA-256 over the canonical form of the lock. Recorded in the audit trail when the lock
    /// is installed, so a receipt can prove which intent every later decision was held to.
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// Would this lock permit `action`, called with `arguments`, touching `references`?
    ///
    /// `references` are the protected values the call names (the caller extracts them, since
    /// only the vault knows which ref-shaped tokens are real refs).
    pub fn check(
        &self,
        action: &str,
        arguments: &Value,
        references: &[EntityRef],
    ) -> Result<(), IntentViolation> {
        if self.forbidden.contains(action) {
            return Err(IntentViolation::Forbidden { action: action.into() });
        }
        if !self.allowed.contains(action) {
            return Err(IntentViolation::OutsideIntent { action: action.into() });
        }
        if let Some(bound) = &self.bound {
            if let Some(r) = references.iter().find(|r| !bound.contains(*r)) {
                return Err(IntentViolation::UnboundReference { action: action.into(), reference: r.clone() });
            }
        }
        if let Some(pins) = self.pinned.get(action) {
            for (argument, expected) in pins {
                let actual = arguments.get(argument).and_then(Value::as_str);
                if actual != Some(expected.0.as_str()) {
                    return Err(IntentViolation::PinnedArgument {
                        action: action.into(),
                        argument: argument.clone(),
                        expected: expected.clone(),
                    });
                }
            }
        }
        Ok(())
    }
}

impl IntentLockBuilder {
    pub fn allow(mut self, actions: &[&str]) -> Self {
        self.allowed.extend(actions.iter().map(|a| a.to_string()));
        self
    }

    pub fn forbid(mut self, actions: &[&str]) -> Self {
        self.forbidden.extend(actions.iter().map(|a| a.to_string()));
        self
    }

    /// Restrict the run to acting on exactly these protected values.
    pub fn bind(mut self, references: &[EntityRef]) -> Self {
        self.bound.get_or_insert_with(BTreeSet::new).extend(references.iter().cloned());
        self
    }

    /// `action`'s `argument` must be exactly `reference`. Also binds the reference.
    pub fn pin(mut self, action: &str, argument: &str, reference: EntityRef) -> Self {
        self = self.bind(std::slice::from_ref(&reference));
        self.pinned.entry(action.into()).or_default().insert(argument.into(), reference);
        self
    }

    pub fn seal(self) -> IntentLock {
        let mut lock = IntentLock {
            purpose: self.purpose,
            allowed: self.allowed,
            forbidden: self.forbidden,
            bound: self.bound,
            pinned: self.pinned,
            fingerprint: String::new(),
        };
        // BTree collections serialize in a fixed order, so equal locks hash equally.
        let canonical = serde_json::to_vec(&lock).unwrap_or_default();
        lock.fingerprint = hex(&Sha256::digest(&canonical));
        lock
    }
}

/// Why a proposed action was refused by the lock. Carries names and refs, never values.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "violation")]
pub enum IntentViolation {
    Forbidden { action: String },
    OutsideIntent { action: String },
    UnboundReference { action: String, reference: EntityRef },
    PinnedArgument { action: String, argument: String, expected: EntityRef },
}

impl std::fmt::Display for IntentViolation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IntentViolation::Forbidden { action } => {
                write!(f, "'{action}' is explicitly forbidden by the owner's intent")
            }
            IntentViolation::OutsideIntent { action } => {
                write!(f, "'{action}' is not part of what the owner asked for")
            }
            IntentViolation::UnboundReference { action, reference } => {
                write!(f, "'{action}' names {reference}, which is not part of the owner's request")
            }
            IntentViolation::PinnedArgument { action, argument, expected } => {
                write!(f, "'{action}' must use {expected} for '{argument}', exactly as the owner asked")
            }
        }
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn r(s: &str) -> EntityRef {
        EntityRef(s.into())
    }

    /// §15, verbatim: transfer ₹25,000 to Ravi.
    fn transfer_lock() -> IntentLock {
        IntentLock::builder(Purpose::new("payment").unwrap())
            .allow(&["verify_beneficiary", "select_account", "transfer"])
            .forbid(&["add_beneficiary", "export_account", "save_banking_info"])
            .bind(&[r("PERSON_01"), r("ACCOUNT_01")])
            .pin("transfer", "amount", r("AMOUNT_01"))
            .pin("transfer", "to", r("ACCOUNT_01"))
            .seal()
    }

    #[test]
    fn the_requested_transfer_passes() {
        let lock = transfer_lock();
        let args = json!({"to": "ACCOUNT_01", "amount": "AMOUNT_01"});
        assert!(lock.check("transfer", &args, &[r("ACCOUNT_01"), r("AMOUNT_01")]).is_ok());
        assert!(lock.check("verify_beneficiary", &json!({"who": "PERSON_01"}), &[r("PERSON_01")]).is_ok());
    }

    #[test]
    fn increasing_the_amount_is_refused() {
        let lock = transfer_lock();
        let args = json!({"to": "ACCOUNT_01", "amount": "30000"});
        assert!(matches!(
            lock.check("transfer", &args, &[r("ACCOUNT_01")]),
            Err(IntentViolation::PinnedArgument { argument, .. }) if argument == "amount"
        ));
    }

    #[test]
    fn a_second_beneficiary_is_refused() {
        let lock = transfer_lock();
        let args = json!({"who": "PERSON_02"});
        assert_eq!(
            lock.check("verify_beneficiary", &args, &[r("PERSON_02")]),
            Err(IntentViolation::UnboundReference { action: "verify_beneficiary".into(), reference: r("PERSON_02") })
        );
    }

    #[test]
    fn forbidden_beats_allowed_and_unknown_actions_are_denied() {
        let lock = IntentLock::builder(Purpose::new("payment").unwrap())
            .allow(&["export_account"])
            .forbid(&["export_account"])
            .seal();
        assert!(matches!(lock.check("export_account", &json!({}), &[]), Err(IntentViolation::Forbidden { .. })));
        assert!(matches!(
            transfer_lock().check("export_all_customers", &json!({}), &[]),
            Err(IntentViolation::OutsideIntent { .. })
        ));
    }

    #[test]
    fn the_fingerprint_is_stable_and_sensitive_to_every_term() {
        assert_eq!(transfer_lock().fingerprint(), transfer_lock().fingerprint());
        assert_eq!(transfer_lock().fingerprint().len(), 64);
        let looser = IntentLock::builder(Purpose::new("payment").unwrap())
            .allow(&["verify_beneficiary", "select_account", "transfer"])
            .forbid(&["add_beneficiary", "export_account"])
            .bind(&[r("PERSON_01"), r("ACCOUNT_01")])
            .pin("transfer", "amount", r("AMOUNT_01"))
            .pin("transfer", "to", r("ACCOUNT_01"))
            .seal();
        assert_ne!(transfer_lock().fingerprint(), looser.fingerprint());
    }
}
