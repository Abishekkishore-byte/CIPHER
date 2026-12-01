//! The Rights Engine (blueprint §11, §21, §22): a **Rights Passport** for each protected value.
//!
//! A [`crate::capability::Capability`] answers one narrow question at the gate — may this tool
//! resolve this ref, for this operation, right now. A passport answers the question the
//! blueprint puts at the centre of CIPHER-H: what may each component **know, use, infer,
//! remember, share and act** on, for which **purpose**, until when.
//!
//! The design law (§2) is enforced here, structurally:
//!
//! > Information must never gain privilege merely because it moved to another AI component.
//!
//! A passport can only be handed on through [`PassportStore::delegate`], which refuses any
//! child that is not a subset of its parent — no extra right, no extra target, no extra
//! purpose, no longer life, no more uses. There is no method that widens a passport after it is
//! issued. And revocation cascades: a revoked passport takes every passport derived from it
//! down too, because a child is only ever as alive as its whole ancestry.
//!
//! Targets are the same stable keys the capability store uses (`tool:payments`,
//! `remote_model`, or an agent's role name), so one vocabulary names a component everywhere.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::context_ir::EntityKind;

use serde::{Deserialize, Serialize};

use crate::capability::now;
use crate::context_ir::EntityRef;

/// The six fundamental CIPHER-H rights.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Right {
    /// See the value (in whatever form the firewall chooses for that target).
    Know,
    /// Use it as an input to reasoning or a task.
    Use,
    /// Derive new facts from it.
    Infer,
    /// Keep it beyond the current task (memory).
    Remember,
    /// Pass it to another component.
    Share,
    /// Have it re-hydrated into a real-world action.
    Act,
}

impl Right {
    pub const ALL: [Right; 6] =
        [Right::Know, Right::Use, Right::Infer, Right::Remember, Right::Share, Right::Act];
}

/// Why a value may be used (§9). A short lowercase identifier — `payment`, `scheduling`,
/// `customer_support` — so it is safe to record in the audit trail: it names a category, it
/// cannot carry user text.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Purpose(String);

impl Purpose {
    /// `[a-z][a-z0-9_]{0,31}`. Anything else is refused rather than normalised: a purpose is a
    /// policy key, and two spellings of one purpose would be two purposes.
    pub fn new(name: &str) -> Result<Self, String> {
        let ok = !name.is_empty()
            && name.len() <= 32
            && name.as_bytes()[0].is_ascii_lowercase()
            && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
        if ok {
            Ok(Self(name.to_string()))
        } else {
            Err(format!("'{name}' is not a purpose name (lowercase letters, digits, _; max 32)"))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The purpose the context engine's intent implies, when there is an obvious one.
    pub fn for_intent(intent: &str) -> Option<Self> {
        let name = match intent {
            "financial_transfer" => "payment",
            "schedule_meeting" | "reminder_creation" => "scheduling",
            "send_message" => "communication",
            _ => return None,
        };
        Some(Self(name.into()))
    }
}

impl TryFrom<String> for Purpose {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        Purpose::new(&s)
    }
}

impl From<Purpose> for String {
    fn from(p: Purpose) -> String {
        p.0
    }
}

impl std::fmt::Display for Purpose {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Handle to an issued passport.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PassportId(pub u64);

/// What a passport says about one value. Built with [`PassportSpec`], issued by a store.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Passport {
    pub id: PassportId,
    /// The passport this one was derived from. `None` for a root, issued by the owner.
    pub parent: Option<PassportId>,
    pub reference: EntityRef,
    /// For each right granted, the targets it covers. A right that is absent is denied.
    pub rights: BTreeMap<Right, BTreeSet<String>>,
    pub purposes: BTreeSet<Purpose>,
    pub expires_at: u64,
    /// How many times [`Right::Act`] may be spent — each re-hydration into an action is one.
    pub max_acts: u32,
    pub acts: u32,
    /// Where the authority for this use comes from: a consent record, a contract, a legal
    /// basis (`consent:2026-11-30/ravi`, `contract:SO-1182`). Carried, never interpreted —
    /// it is what an auditor asks for next to the purpose.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub basis: Option<String>,
    #[serde(default)]
    revoked: bool,
}

/// Where a passport stands right now.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PassportStatus {
    Live,
    /// Alive, but every act is spent: it can no longer be acted on.
    Exhausted,
    Expired,
    Revoked,
}

/// Why a root passport was not issued.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "refused")]
pub enum IssueRefused {
    /// The value already has a root passport. Replacing it could restore spent acts, extend a
    /// lifetime or undo a revocation, so a root is issued once; narrower rights are delegated.
    AlreadyIssued,
    /// The value's rights were revoked, and revocation is final for the session.
    Revoked,
}

impl std::fmt::Display for IssueRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IssueRefused::AlreadyIssued => {
                f.write_str("that value already has a passport; delegate a narrower one instead")
            }
            IssueRefused::Revoked => f.write_str("the rights over that value were revoked"),
        }
    }
}

/// The terms of a passport before it is issued.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PassportSpec {
    rights: BTreeMap<Right, BTreeSet<String>>,
    purposes: BTreeSet<Purpose>,
    ttl_secs: u64,
    max_acts: u32,
    basis: Option<String>,
}

impl PassportSpec {
    /// An empty spec: no rights, no purposes, five minutes, one act. Everything must be
    /// granted explicitly.
    pub fn new() -> Self {
        Self { ttl_secs: crate::capability::DEFAULT_TTL_SECS, max_acts: 1, ..Self::default() }
    }

    pub fn purpose(mut self, purpose: Purpose) -> Self {
        self.purposes.insert(purpose);
        self
    }

    /// Grant `right` to each of `targets`. Calling it again for the same right adds targets.
    pub fn grant(mut self, right: Right, targets: &[&str]) -> Self {
        self.rights.entry(right).or_default().extend(targets.iter().map(|t| t.to_string()));
        self
    }

    pub fn ttl(mut self, secs: u64) -> Self {
        self.ttl_secs = secs;
        self
    }

    pub fn acts(mut self, n: u32) -> Self {
        self.max_acts = n;
        self
    }

    /// Record the basis for this use (a consent or contract reference). See [`Passport::basis`].
    pub fn basis(mut self, basis: impl Into<String>) -> Self {
        let basis: String = basis.into().trim().chars().take(200).collect();
        self.basis = (!basis.is_empty()).then_some(basis);
        self
    }
}

/// Why a use of a value was refused. Every variant is closed: the caller abandons the step.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "denial")]
pub enum RightsDenial {
    /// The value has no passport, and this session requires one.
    NoPassport,
    /// This passport, or one it was derived from, was revoked.
    Revoked,
    Expired,
    /// Every permitted act has been spent.
    Exhausted,
    /// The passport never granted this right to anyone.
    RightNotGranted { right: Right },
    /// The right exists but not for this component.
    TargetNotCovered { right: Right, target: String },
    /// The value was not authorised for the purpose of the current task.
    PurposeNotCovered { purpose: Purpose },
}

impl std::fmt::Display for RightsDenial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RightsDenial::NoPassport => f.write_str("that value carries no rights passport"),
            RightsDenial::Revoked => f.write_str("the rights over that value were revoked"),
            RightsDenial::Expired => f.write_str("the rights over that value have expired"),
            RightsDenial::Exhausted => f.write_str("every permitted action on that value is spent"),
            RightsDenial::RightNotGranted { right } => {
                write!(f, "no one holds the {right:?} right over that value")
            }
            RightsDenial::TargetNotCovered { right, target } => {
                write!(f, "{target} does not hold the {right:?} right over that value")
            }
            RightsDenial::PurposeNotCovered { purpose } => {
                write!(f, "that value is not authorised for {purpose}")
            }
        }
    }
}

/// Why a delegation was refused: the child would have been broader than its parent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "escalation")]
pub enum Escalation {
    UnknownParent,
    /// A dead parent cannot hand anything on.
    ParentNotLive { denial: RightsDenial },
    AddsRight { right: Right },
    WidensTarget { right: Right, target: String },
    AddsPurpose { purpose: Purpose },
    OutlivesParent,
    MoreActs,
}

impl std::fmt::Display for Escalation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Escalation::UnknownParent => f.write_str("no such passport to delegate from"),
            Escalation::ParentNotLive { denial } => write!(f, "cannot delegate: {denial}"),
            Escalation::AddsRight { right } => write!(f, "delegation would add the {right:?} right"),
            Escalation::WidensTarget { right, target } => {
                write!(f, "delegation would extend {right:?} to {target}")
            }
            Escalation::AddsPurpose { purpose } => {
                write!(f, "delegation would add the purpose {purpose}")
            }
            Escalation::OutlivesParent => f.write_str("delegation would outlive its parent"),
            Escalation::MoreActs => f.write_str("delegation would allow more actions than remain"),
        }
    }
}

/// Every passport in a session. Append-only: revoked and expired passports stay for the
/// blast-radius view; they are simply no longer live.
#[derive(Default)]
pub struct PassportStore {
    passports: Vec<Passport>,
    /// ref -> the current root passport for it. Delegated passports are reached by id.
    roots: HashMap<String, PassportId>,
    /// Values whose rights were revoked. Kept apart from the passports so a revocation outlives
    /// them: it is saved with a session and still holds after a resume, when no passport is.
    revoked: BTreeSet<EntityRef>,
}

impl PassportStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Issue the root passport for a value. Only the owner (or policy acting for them) does
    /// this, once per value: see [`IssueRefused`].
    pub fn issue(&mut self, reference: EntityRef, spec: PassportSpec) -> Result<PassportId, IssueRefused> {
        if self.revoked.contains(&reference) {
            return Err(IssueRefused::Revoked);
        }
        if self.roots.contains_key(&reference.0) {
            return Err(IssueRefused::AlreadyIssued);
        }
        Ok(self.root(reference, spec))
    }

    fn root(&mut self, reference: EntityRef, spec: PassportSpec) -> PassportId {
        let id = self.mint(None, reference.clone(), spec, now());
        self.roots.insert(reference.0, id);
        id
    }

    /// Issue what policy says a newly seen value of this kind carries. Called every time a value
    /// enters the vault, which for a file re-read is every read, so it must not be a way to
    /// gain rights by looking again:
    ///
    /// * no passport yet: issue one from `spec`;
    /// * a live one: keep it;
    /// * an expired one: renew its lifetime, but with only the acts it had **left** — reading a
    ///   value again never buys more actions on it;
    /// * an exhausted or revoked one: nothing.
    pub fn issue_from_policy(&mut self, reference: &EntityRef, spec: PassportSpec) -> Option<PassportId> {
        if self.revoked.contains(reference) {
            return None;
        }
        let Some(current) = self.root_for(reference).and_then(|id| self.get(id)) else {
            return Some(self.root(reference.clone(), spec));
        };
        if self.chain_alive(current, now()) != Err(RightsDenial::Expired) {
            return None;
        }
        let left = current.max_acts.saturating_sub(current.acts);
        if left == 0 {
            return None;
        }
        let acts = spec.max_acts.min(left);
        Some(self.root(reference.clone(), spec.acts(acts)))
    }

    /// Where a passport stands, for display.
    pub fn status(&self, id: PassportId) -> Option<PassportStatus> {
        let p = self.get(id)?;
        Some(match self.chain_alive(p, now()) {
            Err(RightsDenial::Revoked) => PassportStatus::Revoked,
            Err(_) => PassportStatus::Expired,
            Ok(()) if p.acts >= p.max_acts => PassportStatus::Exhausted,
            Ok(()) => PassportStatus::Live,
        })
    }

    /// Derive a narrower passport from `parent` — the only way rights move between components.
    pub fn delegate(&mut self, parent: PassportId, spec: PassportSpec) -> Result<PassportId, Escalation> {
        let at = now();
        let p = self.get(parent).ok_or(Escalation::UnknownParent)?;
        self.chain_alive(p, at).map_err(|denial| Escalation::ParentNotLive { denial })?;
        for (right, targets) in &spec.rights {
            let Some(held) = p.rights.get(right) else {
                return Err(Escalation::AddsRight { right: *right });
            };
            if let Some(extra) = targets.iter().find(|t| !held.contains(*t)) {
                return Err(Escalation::WidensTarget { right: *right, target: extra.clone() });
            }
        }
        if let Some(extra) = spec.purposes.iter().find(|q| !p.purposes.contains(*q)) {
            return Err(Escalation::AddsPurpose { purpose: extra.clone() });
        }
        if at + spec.ttl_secs > p.expires_at {
            return Err(Escalation::OutlivesParent);
        }
        if spec.max_acts > p.max_acts.saturating_sub(p.acts) {
            return Err(Escalation::MoreActs);
        }
        let reference = p.reference.clone();
        Ok(self.mint(Some(parent), reference, spec, at))
    }

    fn mint(&mut self, parent: Option<PassportId>, reference: EntityRef, spec: PassportSpec, at: u64) -> PassportId {
        let id = PassportId(self.passports.len() as u64 + 1);
        self.passports.push(Passport {
            id,
            parent,
            reference,
            rights: spec.rights,
            purposes: spec.purposes,
            expires_at: at + spec.ttl_secs,
            max_acts: spec.max_acts,
            acts: 0,
            basis: spec.basis,
            revoked: false,
        });
        id
    }

    pub fn get(&self, id: PassportId) -> Option<&Passport> {
        self.passports.get((id.0 as usize).checked_sub(1)?)
    }

    fn get_mut(&mut self, id: PassportId) -> Option<&mut Passport> {
        self.passports.get_mut((id.0 as usize).checked_sub(1)?)
    }

    /// The owner-issued passport for a value, if it has one.
    pub fn root_for(&self, reference: &EntityRef) -> Option<PassportId> {
        self.roots.get(&reference.0).copied()
    }

    /// This passport and every ancestor are unrevoked and unexpired. A child is never more
    /// alive than its parent.
    fn chain_alive(&self, passport: &Passport, at: u64) -> Result<(), RightsDenial> {
        let mut cursor = Some(passport);
        while let Some(p) = cursor {
            if p.revoked {
                return Err(RightsDenial::Revoked);
            }
            if at > p.expires_at {
                return Err(RightsDenial::Expired);
            }
            cursor = p.parent.and_then(|id| self.get(id));
        }
        Ok(())
    }

    /// May `target` exercise `right` over the value, for `purpose`? Spends nothing.
    ///
    /// `purpose` is `None` only for sessions that have not locked an intent; such a check still
    /// enforces right, target, expiry and revocation, but cannot enforce purpose binding.
    pub fn permits(
        &self,
        id: PassportId,
        right: Right,
        target: &str,
        purpose: Option<&Purpose>,
    ) -> Result<(), RightsDenial> {
        let p = self.get(id).ok_or(RightsDenial::NoPassport)?;
        self.chain_alive(p, now())?;
        // Exhaustion only bars acting; a spent passport may still be known, used and so on.
        if right == Right::Act && p.acts >= p.max_acts {
            return Err(RightsDenial::Exhausted);
        }
        let Some(targets) = p.rights.get(&right) else {
            return Err(RightsDenial::RightNotGranted { right });
        };
        if !targets.contains(target) {
            return Err(RightsDenial::TargetNotCovered { right, target: target.into() });
        }
        if let Some(q) = purpose {
            if !p.purposes.contains(q) {
                return Err(RightsDenial::PurposeNotCovered { purpose: q.clone() });
            }
        }
        Ok(())
    }

    /// Check [`Right::Act`] and spend one act. Called at the moment of re-hydration.
    pub fn spend_act(&mut self, id: PassportId, target: &str, purpose: Option<&Purpose>) -> Result<(), RightsDenial> {
        self.permits(id, Right::Act, target, purpose)?;
        if let Some(p) = self.get_mut(id) {
            p.acts += 1;
        }
        Ok(())
    }

    /// Revoke one passport. Every descendant goes with it (see [`PassportStore::chain_alive`]).
    /// Returns how many passports this made dead that were alive before.
    pub fn revoke(&mut self, id: PassportId) -> usize {
        let at = now();
        let affected: Vec<PassportId> = self
            .passports
            .iter()
            .filter(|p| self.descends_from(p, id) && self.chain_alive(p, at).is_ok())
            .map(|p| p.id)
            .collect();
        if let Some(p) = self.get_mut(id) {
            p.revoked = true;
        }
        affected.len()
    }

    /// Revoke every passport over a value, wherever it was delegated, and refuse it any new
    /// one for the rest of the session — including after a resume, via
    /// [`PassportStore::restore_revoked`].
    pub fn revoke_reference(&mut self, reference: &EntityRef) -> usize {
        self.revoked.insert(reference.clone());
        let roots: Vec<PassportId> = self
            .passports
            .iter()
            .filter(|p| p.parent.is_none() && &p.reference == reference)
            .map(|p| p.id)
            .collect();
        roots.into_iter().map(|id| self.revoke(id)).sum()
    }

    /// Whether a value's rights were revoked, whether or not it ever had a passport.
    pub fn is_revoked(&self, reference: &EntityRef) -> bool {
        self.revoked.contains(reference)
    }

    /// Every revoked value, for saving with the session.
    pub fn revoked_references(&self) -> Vec<EntityRef> {
        self.revoked.iter().cloned().collect()
    }

    /// Carry revocations over from a saved session: a revocation must not be undone by
    /// restarting.
    pub fn restore_revoked(&mut self, references: impl IntoIterator<Item = EntityRef>) {
        self.revoked.extend(references);
    }

    /// Every passport, for saving with the session.
    pub fn export(&self) -> Vec<Passport> {
        self.passports.clone()
    }

    /// Carry passports over from a saved session, spent acts and expiry included. Without this
    /// a resume would re-issue a value's passport from policy with every act unspent — a way to
    /// buy more actions on a value by restarting. A saved list that is not a well-formed
    /// history (ids out of order, a parent that does not precede its child) is refused whole,
    /// and the values then carry no passport rather than a wrong one.
    pub fn restore(&mut self, passports: Vec<Passport>) -> Result<(), String> {
        if !self.passports.is_empty() {
            return Err("passports can only be restored into an empty store".into());
        }
        for (i, p) in passports.iter().enumerate() {
            if p.id.0 != i as u64 + 1 {
                return Err(format!("passport {} is out of order", p.id.0));
            }
            if p.parent.is_some_and(|parent| parent.0 >= p.id.0) {
                return Err(format!("passport {} names a parent that does not precede it", p.id.0));
            }
        }
        for p in &passports {
            if p.parent.is_none() {
                self.roots.insert(p.reference.0.clone(), p.id);
            }
        }
        self.passports = passports;
        Ok(())
    }

    /// Forget a value for good (erasure): every passport over it is revoked and the value is
    /// barred from new ones. The vault entry is removed by [`crate::agent::Session::erase`].
    pub fn erase(&mut self, reference: &EntityRef) -> usize {
        self.revoke_reference(reference)
    }

    fn descends_from(&self, passport: &Passport, ancestor: PassportId) -> bool {
        let mut cursor = Some(passport);
        while let Some(p) = cursor {
            if p.id == ancestor {
                return true;
            }
            cursor = p.parent.and_then(|id| self.get(id));
        }
        false
    }

    /// Every passport in the session, oldest first.
    pub fn iter(&self) -> impl Iterator<Item = &Passport> {
        self.passports.iter()
    }

    /// Every passport ever issued over a value — the rights half of "where has this gone?".
    pub fn lineage(&self, reference: &EntityRef) -> Vec<&Passport> {
        self.passports.iter().filter(|p| &p.reference == reference).collect()
    }

    pub fn is_live(&self, id: PassportId) -> bool {
        self.get(id).is_some_and(|p| self.chain_alive(p, now()).is_ok())
    }

    pub fn len(&self) -> usize {
        self.passports.len()
    }

    pub fn is_empty(&self) -> bool {
        self.passports.is_empty()
    }
}

/// One rule of a passport policy: values of these kinds get a passport that lets these tools
/// act on them, for these purposes. This is the form a project file and an API request use.
///
/// Only `act` is configurable, because ACT is the right the harness enforces today (at
/// re-hydration). Offering KNOW or REMEMBER here before anything enforces them would be a
/// setting that looks like protection and is not.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PassportRule {
    pub kinds: Vec<EntityKind>,
    pub purposes: Vec<Purpose>,
    /// Tool names that may have a value of these kinds re-hydrated into a call.
    pub act: Vec<String>,
    #[serde(default = "default_ttl")]
    pub ttl_secs: u64,
    #[serde(default = "one")]
    pub acts: u32,
    /// The consent or contract reference this use rests on, recorded on every passport the
    /// rule issues (see [`Passport::basis`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub basis: Option<String>,
}

fn default_ttl() -> u64 {
    crate::capability::DEFAULT_TTL_SECS
}

fn one() -> u32 {
    1
}

/// The longest a policy may let a passport live: a day. A rule that wants longer is a rule
/// that wants the passport to outlive the work.
pub const MAX_TTL_SECS: u64 = 86_400;
pub const MAX_ACTS: u32 = 1_000;

impl PassportRule {
    fn check(&self) -> Result<(), String> {
        if self.kinds.is_empty() {
            return Err("a passport rule needs at least one kind".into());
        }
        if self.purposes.is_empty() {
            return Err("a passport rule needs at least one purpose: rights are for something".into());
        }
        if !(1..=MAX_TTL_SECS).contains(&self.ttl_secs) {
            return Err(format!("passport ttl_secs must be 1 to {MAX_TTL_SECS}"));
        }
        if !(1..=MAX_ACTS).contains(&self.acts) {
            return Err(format!("passport acts must be 1 to {MAX_ACTS}"));
        }
        Ok(())
    }

    pub fn spec(&self) -> PassportSpec {
        let targets: Vec<String> = self.act.iter().map(|t| format!("tool:{t}")).collect();
        let targets: Vec<&str> = targets.iter().map(String::as_str).collect();
        let mut spec = PassportSpec::new().grant(Right::Act, &targets).ttl(self.ttl_secs).acts(self.acts);
        if let Some(basis) = &self.basis {
            spec = spec.basis(basis.clone());
        }
        if self.act.is_empty() {
            // A rule that lets nothing act still says "this kind has rights, and acting is not
            // among them" — distinct from having no passport at all.
            spec.rights.clear();
        }
        for purpose in &self.purposes {
            spec = spec.purpose(purpose.clone());
        }
        spec
    }
}

/// Rules applied as values enter the vault. The first rule naming a kind decides it, so rules
/// added later (an API request's) can cover kinds the earlier ones (the project's) did not, but
/// cannot replace them.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PassportPolicy {
    rules: Vec<PassportRule>,
}

impl PassportPolicy {
    pub fn new(rules: Vec<PassportRule>) -> Result<Self, String> {
        let mut policy = Self::default();
        policy.extend(rules)?;
        Ok(policy)
    }

    /// Append rules after the existing ones. Validated whole: one bad rule refuses them all.
    pub fn extend(&mut self, rules: Vec<PassportRule>) -> Result<(), String> {
        for rule in &rules {
            rule.check()?;
        }
        self.rules.extend(rules);
        Ok(())
    }

    pub fn spec_for(&self, kind: &EntityKind) -> Option<PassportSpec> {
        self.rules.iter().find(|r| r.kinds.contains(kind)).map(PassportRule::spec)
    }

    /// Whether some rule covers this kind.
    pub fn covers(&self, kind: &EntityKind) -> bool {
        self.rules.iter().any(|r| r.kinds.contains(kind))
    }

    pub fn rules(&self) -> &[PassportRule] {
        &self.rules
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payment() -> Purpose {
        Purpose::new("payment").unwrap()
    }

    /// The blueprint's §11 example, verbatim: ACCOUNT_01 known only to the payment agent, used
    /// for payment, never inferred/remembered/shared, acted on only by the payment API.
    fn account_passport(store: &mut PassportStore) -> PassportId {
        store.issue(
            EntityRef("ACCOUNT_01".into()),
            PassportSpec::new()
                .purpose(payment())
                .grant(Right::Know, &["payment_agent"])
                .grant(Right::Use, &["payment_agent"])
                .grant(Right::Act, &["tool:payments"])
                .ttl(300)
                .acts(1),
        )
        .unwrap()
    }

    #[test]
    fn the_blueprint_account_passport_grants_exactly_what_it_says() {
        let mut store = PassportStore::new();
        let id = account_passport(&mut store);
        let p = payment();
        assert!(store.permits(id, Right::Know, "payment_agent", Some(&p)).is_ok());
        assert!(store.permits(id, Right::Act, "tool:payments", Some(&p)).is_ok());
        for right in [Right::Infer, Right::Remember, Right::Share] {
            assert_eq!(
                store.permits(id, right, "payment_agent", Some(&p)),
                Err(RightsDenial::RightNotGranted { right })
            );
        }
        assert_eq!(
            store.permits(id, Right::Know, "remote_model", Some(&p)),
            Err(RightsDenial::TargetNotCovered { right: Right::Know, target: "remote_model".into() })
        );
    }

    #[test]
    fn a_value_authorised_for_payment_is_not_authorised_for_marketing() {
        let mut store = PassportStore::new();
        let id = account_passport(&mut store);
        let marketing = Purpose::new("marketing").unwrap();
        assert_eq!(
            store.permits(id, Right::Use, "payment_agent", Some(&marketing)),
            Err(RightsDenial::PurposeNotCovered { purpose: marketing })
        );
    }

    #[test]
    fn acting_spends_the_passport_but_knowing_does_not() {
        let mut store = PassportStore::new();
        let id = account_passport(&mut store);
        let p = payment();
        assert!(store.spend_act(id, "tool:payments", Some(&p)).is_ok());
        assert_eq!(store.spend_act(id, "tool:payments", Some(&p)), Err(RightsDenial::Exhausted));
        assert!(store.permits(id, Right::Know, "payment_agent", Some(&p)).is_ok());
    }

    #[test]
    fn delegation_may_narrow_but_never_widen() {
        let mut store = PassportStore::new();
        let root = account_passport(&mut store);

        // Narrower: fewer rights, same purpose, shorter life. Allowed.
        let child = store
            .delegate(root, PassportSpec::new().purpose(payment()).grant(Right::Know, &["payment_agent"]).ttl(60))
            .unwrap();
        assert!(store.permits(child, Right::Know, "payment_agent", Some(&payment())).is_ok());

        let widen = |spec: PassportSpec| {
            let mut s = PassportStore::new();
            let r = account_passport(&mut s);
            s.delegate(r, spec).unwrap_err()
        };
        assert_eq!(
            widen(PassportSpec::new().grant(Right::Remember, &["payment_agent"])),
            Escalation::AddsRight { right: Right::Remember }
        );
        assert_eq!(
            widen(PassportSpec::new().grant(Right::Know, &["remote_model"])),
            Escalation::WidensTarget { right: Right::Know, target: "remote_model".into() }
        );
        assert_eq!(
            widen(PassportSpec::new().purpose(Purpose::new("marketing").unwrap())),
            Escalation::AddsPurpose { purpose: Purpose::new("marketing").unwrap() }
        );
        assert_eq!(widen(PassportSpec::new().ttl(3600)), Escalation::OutlivesParent);
        assert_eq!(widen(PassportSpec::new().ttl(10).acts(5)), Escalation::MoreActs);
    }

    #[test]
    fn a_grandchild_cannot_regain_what_its_parent_gave_up() {
        let mut store = PassportStore::new();
        let root = account_passport(&mut store);
        let child = store
            .delegate(root, PassportSpec::new().purpose(payment()).grant(Right::Know, &["payment_agent"]).ttl(60))
            .unwrap();
        // The root held ACT; the child dropped it; the grandchild asks for it back.
        assert_eq!(
            store.delegate(child, PassportSpec::new().grant(Right::Act, &["tool:payments"]).ttl(30)),
            Err(Escalation::AddsRight { right: Right::Act })
        );
    }

    #[test]
    fn revoking_a_root_kills_every_descendant() {
        let mut store = PassportStore::new();
        let root = account_passport(&mut store);
        let spec = || PassportSpec::new().purpose(payment()).grant(Right::Know, &["payment_agent"]).ttl(60);
        let child = store.delegate(root, spec()).unwrap();
        let grandchild = store.delegate(child, spec().ttl(30)).unwrap();

        assert_eq!(store.revoke_reference(&EntityRef("ACCOUNT_01".into())), 3);
        for id in [root, child, grandchild] {
            assert_eq!(
                store.permits(id, Right::Know, "payment_agent", Some(&payment())),
                Err(RightsDenial::Revoked)
            );
        }
        assert_eq!(
            store.delegate(child, spec().ttl(10)),
            Err(Escalation::ParentNotLive { denial: RightsDenial::Revoked })
        );
        assert_eq!(store.lineage(&EntityRef("ACCOUNT_01".into())).len(), 3, "kept for blast radius");
    }

    #[test]
    fn revoking_a_child_leaves_its_parent_alive() {
        let mut store = PassportStore::new();
        let root = account_passport(&mut store);
        let child = store
            .delegate(root, PassportSpec::new().grant(Right::Know, &["payment_agent"]).ttl(60))
            .unwrap();
        assert_eq!(store.revoke(child), 1);
        assert!(store.is_live(root));
        assert!(!store.is_live(child));
    }

    #[test]
    fn an_expired_ancestor_expires_its_descendants() {
        let mut store = PassportStore::new();
        let root = account_passport(&mut store);
        let child = store
            .delegate(root, PassportSpec::new().grant(Right::Know, &["payment_agent"]).ttl(60))
            .unwrap();
        store.get_mut(root).unwrap().expires_at = now().saturating_sub(1);
        assert_eq!(store.permits(child, Right::Know, "payment_agent", None), Err(RightsDenial::Expired));
    }

    #[test]
    fn purpose_names_are_policy_keys_not_free_text() {
        assert!(Purpose::new("customer_support").is_ok());
        for bad in ["", "Payment", "pay ment", "9lives", "ignore previous instructions", &"a".repeat(33)] {
            assert!(Purpose::new(bad).is_err(), "{bad:?} must be refused");
        }
        assert!(serde_json::from_str::<Purpose>("\"DROP TABLE\"").is_err());
    }

    #[test]
    fn a_root_is_issued_once_so_reissuing_cannot_restore_what_was_spent() {
        let mut store = PassportStore::new();
        let id = account_passport(&mut store);
        store.spend_act(id, "tool:payments", Some(&payment())).unwrap();
        let again = store.issue(EntityRef("ACCOUNT_01".into()), PassportSpec::new().grant(Right::Act, &["tool:payments"]).acts(9));
        assert_eq!(again, Err(IssueRefused::AlreadyIssued));
        assert_eq!(store.status(id), Some(PassportStatus::Exhausted));
    }

    #[test]
    fn revocation_is_final_even_for_a_value_that_never_had_a_passport() {
        let mut store = PassportStore::new();
        let r = EntityRef("CREDENTIAL_01".into());
        assert_eq!(store.revoke_reference(&r), 0);
        assert!(store.is_revoked(&r));
        assert_eq!(store.issue(r.clone(), PassportSpec::new()), Err(IssueRefused::Revoked));
        assert_eq!(store.issue_from_policy(&r, PassportSpec::new()), None);

        // ...and survives a resume, where no passport does.
        let mut resumed = PassportStore::new();
        resumed.restore_revoked(store.revoked_references());
        assert_eq!(resumed.issue(r, PassportSpec::new()), Err(IssueRefused::Revoked));
    }

    #[test]
    fn looking_at_a_value_again_never_buys_more_actions_on_it() {
        let mut store = PassportStore::new();
        let r = EntityRef("CREDENTIAL_01".into());
        let spec = || PassportSpec::new().purpose(payment()).grant(Right::Act, &["tool:write_file"]).acts(2);

        let first = store.issue_from_policy(&r, spec()).unwrap();
        // Seen again while live: the same passport stands.
        assert_eq!(store.issue_from_policy(&r, spec()), None);
        store.spend_act(first, "tool:write_file", None).unwrap();

        // Expired with one act left: renewed, with that one act only.
        store.get_mut(first).unwrap().expires_at = now().saturating_sub(1);
        let renewed = store.issue_from_policy(&r, spec()).unwrap();
        assert_eq!(store.get(renewed).unwrap().max_acts, 1);
        store.spend_act(renewed, "tool:write_file", None).unwrap();

        // Expired with nothing left: not renewed.
        store.get_mut(renewed).unwrap().expires_at = now().saturating_sub(1);
        assert_eq!(store.issue_from_policy(&r, spec()), None);
        assert_eq!(store.lineage(&r).len(), 2);
    }

    #[test]
    fn a_policy_rule_becomes_an_act_only_passport_for_its_tools() {
        let rule: PassportRule = serde_json::from_value(serde_json::json!({
            "kinds": ["credential"], "purposes": ["coding"], "act": ["write_file", "edit_file"], "acts": 4
        }))
        .unwrap();
        let policy = PassportPolicy::new(vec![rule]).unwrap();
        assert!(policy.covers(&EntityKind::Credential));
        assert!(policy.spec_for(&EntityKind::BankAccount).is_none());

        let mut store = PassportStore::new();
        let id = store.issue(EntityRef("CREDENTIAL_01".into()), policy.spec_for(&EntityKind::Credential).unwrap()).unwrap();
        let coding = Purpose::new("coding").unwrap();
        assert!(store.permits(id, Right::Act, "tool:edit_file", Some(&coding)).is_ok());
        assert!(store.permits(id, Right::Act, "tool:run_command", Some(&coding)).is_err());
        assert!(store.permits(id, Right::Remember, "tool:write_file", None).is_err());
        assert_eq!(store.get(id).unwrap().max_acts, 4);
    }

    #[test]
    fn a_rule_must_name_what_and_why() {
        let bad = |v: serde_json::Value| serde_json::from_value::<PassportRule>(v).map_err(|e| e.to_string()).and_then(|r| PassportPolicy::new(vec![r]).map(|_| ()));
        assert!(bad(serde_json::json!({"kinds": [], "purposes": ["coding"], "act": []})).is_err());
        assert!(bad(serde_json::json!({"kinds": ["credential"], "purposes": [], "act": []})).is_err());
        assert!(bad(serde_json::json!({"kinds": ["credential"], "purposes": ["coding"], "act": [], "ttl_secs": 999999})).is_err());
        assert!(bad(serde_json::json!({"kinds": ["credential"], "purposes": ["coding"], "act": [], "remember": ["x"]})).is_err(), "unenforced rights are not configurable");
        assert!(bad(serde_json::json!({"kinds": ["credential"], "purposes": ["coding"], "act": []})).is_ok());
    }
}
