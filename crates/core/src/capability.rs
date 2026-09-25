//! Capability-scoped re-hydration.
//!
//! The vault answers "what does `ACCOUNT_01` stand for?" for anyone holding a `&Vault`. That
//! is too much authority once a *model* is choosing which tool runs with which arguments: the
//! model could name any ref it has seen, in any tool call, for any purpose, and a bare vault
//! would resolve it.
//!
//! A capability narrows that to a single answerable question: *this* ref, for *this* target,
//! for *this* purpose and operation, this many times, until this moment. Grants are minted by
//! the firewall when it decides an element may be exposed to a target, and spent at the
//! re-hydration gate when that target actually acts.
//!
//! **Why a model cannot forge one.** Not because the ids are unguessable — they are a counter,
//! and pretending otherwise would be the kind of decorative security this system is supposed
//! to be the opposite of. It is structural: a capability id is never rendered into a prompt and
//! there is no argument, field or syntax through which a model can *supply* one. A model emits
//! a ref; the harness looks up whether it already granted that ref to that tool. Forgery would
//! require an input channel that does not exist. The unforgeability is in the shape of the
//! pipeline, not in the entropy of the identifier.

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::context_ir::EntityRef;
use crate::policy::Target;

/// Seconds since the Unix epoch. The clock is only ever used for expiry comparisons.
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Handle to a grant. Never serialized into a prompt (see module docs).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CapabilityId(pub u64);

/// Permission to resolve one ref, for one target, for one stated purpose.
#[derive(Clone, Debug, PartialEq)]
pub struct Capability {
    pub id: CapabilityId,
    pub reference: EntityRef,
    pub target: Target,
    /// Why this grant exists — carried into the audit trail so a resolution is explicable
    /// after the fact, not just permitted at the time.
    pub purpose: String,
    /// Operations this grant covers. Empty means "any operation of this target".
    pub operations: Vec<String>,
    pub issued_at: u64,
    pub expires_at: u64,
    pub max_uses: u32,
    pub uses: u32,
    /// Whether the resolved value may only be used inside the device. Tools that cross the
    /// network must refuse to spend a `local_only` grant.
    pub local_only: bool,
}

impl Capability {
    fn live(&self, at: u64) -> Result<(), Denial> {
        if at > self.expires_at {
            return Err(Denial::Expired);
        }
        if self.uses >= self.max_uses {
            return Err(Denial::Exhausted);
        }
        Ok(())
    }
}

/// Why a re-hydration was refused. Every variant is a *closed* outcome — the caller must
/// abandon the step, never proceed with a placeholder.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "denial")]
pub enum Denial {
    /// No grant was ever issued for this (ref, target) pair. The overwhelmingly common case:
    /// a model naming a ref it saw in one context inside a call to an unrelated tool.
    NoGrant,
    Expired,
    Exhausted,
    /// A grant exists but does not cover the operation being attempted.
    WrongOperation { attempted: String },
    /// The ref resolved to nothing — a ref the model invented rather than one the vault minted.
    UnknownReference,
}

impl std::fmt::Display for Denial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Denial::NoGrant => f.write_str("no capability was granted for that value here"),
            Denial::Expired => f.write_str("the capability for that value has expired"),
            Denial::Exhausted => f.write_str("the capability for that value is already spent"),
            Denial::WrongOperation { attempted } => {
                write!(f, "the capability does not cover the operation '{attempted}'")
            }
            Denial::UnknownReference => f.write_str("that reference does not exist"),
        }
    }
}

/// How long a grant minted alongside an exposure stays good for. Long enough for a model to
/// think and a tool to run; short enough that a ref lifted from an old turn is dead.
pub const DEFAULT_TTL_SECS: u64 = 300;

/// The set of live grants for a session.
#[derive(Default)]
pub struct CapabilityStore {
    grants: HashMap<CapabilityId, Capability>,
    /// (ref, target-key) -> grant, so redemption is a direct lookup rather than a scan.
    index: HashMap<(String, String), CapabilityId>,
    next: u64,
}

/// A stable string key for a target, used only for indexing grants.
fn target_key(target: &Target) -> String {
    match target {
        Target::User => "user".into(),
        Target::LocalModel => "local_model".into(),
        Target::RemoteModel => "remote_model".into(),
        Target::Tool(name) => format!("tool:{name}"),
    }
}

impl CapabilityStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Mint a grant. Called by the firewall at exposure time, never by a tool and never in
    /// response to anything a model emitted.
    pub fn grant(
        &mut self,
        reference: EntityRef,
        target: Target,
        purpose: impl Into<String>,
        operations: Vec<String>,
        max_uses: u32,
        ttl_secs: u64,
    ) -> CapabilityId {
        let issued_at = now();
        self.next += 1;
        let id = CapabilityId(self.next);
        let key = (reference.0.clone(), target_key(&target));
        let local_only = !matches!(target, Target::RemoteModel);
        self.grants.insert(
            id.clone(),
            Capability {
                id: id.clone(),
                reference,
                target,
                purpose: purpose.into(),
                operations,
                issued_at,
                expires_at: issued_at + ttl_secs,
                max_uses,
                uses: 0,
                local_only,
            },
        );
        // A re-grant for the same (ref, target) supersedes the older one in the index. The old
        // grant stays in `grants` for the audit trail but is no longer reachable for spending.
        self.index.insert(key, id.clone());
        id
    }

    /// Spend one use of the grant covering `reference` for `target` and `operation`.
    ///
    /// This is the gate. It is the only path by which a model-chosen argument becomes a real
    /// value, and it fails closed on every unhappy path.
    pub fn redeem(
        &mut self,
        reference: &EntityRef,
        target: &Target,
        operation: &str,
    ) -> Result<CapabilityId, Denial> {
        let key = (reference.0.clone(), target_key(target));
        let id = self.index.get(&key).cloned().ok_or(Denial::NoGrant)?;
        let at = now();
        let grant = self.grants.get_mut(&id).ok_or(Denial::NoGrant)?;
        grant.live(at)?;
        if !grant.operations.is_empty() && !grant.operations.iter().any(|o| o == operation) {
            return Err(Denial::WrongOperation { attempted: operation.into() });
        }
        grant.uses += 1;
        Ok(id)
    }

    /// Whether [`CapabilityStore::redeem`] would succeed, without spending a use. Lets the
    /// harness refuse a call before asking the owner to approve it.
    pub fn check(
        &self,
        reference: &EntityRef,
        target: &Target,
        operation: &str,
    ) -> Result<(), Denial> {
        let key = (reference.0.clone(), target_key(target));
        let id = self.index.get(&key).ok_or(Denial::NoGrant)?;
        let grant = self.grants.get(id).ok_or(Denial::NoGrant)?;
        grant.live(now())?;
        if !grant.operations.is_empty() && !grant.operations.iter().any(|o| o == operation) {
            return Err(Denial::WrongOperation { attempted: operation.into() });
        }
        Ok(())
    }

    /// Inspect without spending — for the dashboard and for explaining a denial to the owner.
    pub fn peek(&self, reference: &EntityRef, target: &Target) -> Option<&Capability> {
        let key = (reference.0.clone(), target_key(target));
        self.index.get(&key).and_then(|id| self.grants.get(id))
    }

    /// Withdraw every grant over one ref, for every target. Used when a value's exposure is
    /// retracted mid-session.
    pub fn revoke_all(&mut self, reference: &EntityRef) {
        self.index.retain(|(r, _), _| r != &reference.0);
    }

    /// Grants that are still live right now — what the privacy dashboard counts.
    pub fn active(&self) -> Vec<&Capability> {
        let at = now();
        self.index
            .values()
            .filter_map(|id| self.grants.get(id))
            .filter(|g| g.live(at).is_ok())
            .collect()
    }

    pub fn len(&self) -> usize {
        self.index.len()
    }

    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store_with_grant() -> (CapabilityStore, EntityRef, Target) {
        let mut store = CapabilityStore::new();
        let reference = EntityRef("ACCOUNT_01".into());
        let target = Target::Tool("payments".into());
        store.grant(
            reference.clone(),
            target.clone(),
            "payment",
            vec!["send".into()],
            1,
            DEFAULT_TTL_SECS,
        );
        (store, reference, target)
    }

    #[test]
    fn a_granted_reference_resolves_once_then_is_spent() {
        let (mut store, reference, target) = store_with_grant();
        assert!(store.redeem(&reference, &target, "send").is_ok());
        assert_eq!(store.redeem(&reference, &target, "send"), Err(Denial::Exhausted));
    }

    #[test]
    fn a_reference_granted_to_one_tool_is_not_redeemable_by_another() {
        let (mut store, reference, _) = store_with_grant();
        let other = Target::Tool("messaging".into());
        assert_eq!(store.redeem(&reference, &other, "send"), Err(Denial::NoGrant));
    }

    #[test]
    fn a_grant_does_not_cover_an_operation_it_was_not_issued_for() {
        let (mut store, reference, target) = store_with_grant();
        assert_eq!(
            store.redeem(&reference, &target, "export"),
            Err(Denial::WrongOperation { attempted: "export".into() })
        );
    }

    #[test]
    fn an_expired_grant_is_refused() {
        let mut store = CapabilityStore::new();
        let reference = EntityRef("ACCOUNT_01".into());
        let target = Target::Tool("payments".into());
        store.grant(reference.clone(), target.clone(), "payment", vec![], 5, 0);
        // ttl of 0 means expires_at == issued_at; `now()` a moment later is already past it,
        // but on a fast clock the two can land in the same second, so force the comparison.
        let id = store.index.get(&(reference.0.clone(), target_key(&target))).unwrap().clone();
        store.grants.get_mut(&id).unwrap().expires_at = now().saturating_sub(1);
        assert_eq!(store.redeem(&reference, &target, "send"), Err(Denial::Expired));
    }

    #[test]
    fn revoking_a_reference_closes_every_target_that_held_it() {
        let mut store = CapabilityStore::new();
        let reference = EntityRef("ACCOUNT_01".into());
        for tool in ["payments", "messaging"] {
            store.grant(
                reference.clone(),
                Target::Tool(tool.into()),
                "p",
                vec![],
                9,
                DEFAULT_TTL_SECS,
            );
        }
        store.revoke_all(&reference);
        for tool in ["payments", "messaging"] {
            assert_eq!(
                store.redeem(&reference, &Target::Tool(tool.into()), "send"),
                Err(Denial::NoGrant)
            );
        }
    }
}
