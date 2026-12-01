//! The Context IR (C-IR): what raw input becomes *before* it is ever tokenized.
//!
//! The single most important property here is enforced by the type system: a [`ContextIR`]
//! **does not contain raw values**. An entity carries an opaque [`EntityRef`] (`PERSON_01`,
//! `AADHAAR_01`) and its *classification* — kind, sensitivity, task-relevance, provenance —
//! but the actual "Ravi" or the twelve Aadhaar digits live only in the on-device
//! [`crate::vault::Vault`], keyed by that ref. So the representation that flows toward a
//! model or a tool starts life with the raw personal data already separated out, and the
//! Privacy Firewall then decides, per target, which refs may be re-exposed and how.
//!
//! This is the inversion at the centre of the design: tokenization happens *after* this, on
//! a representation we have already governed — not on the user's raw sentence.

use serde::{Deserialize, Serialize};

/// An opaque handle to a value that lives in the vault, never in the IR itself. Shaped as
/// `KIND_NN` so it is human-readable in logs and model prompts without revealing anything.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct EntityRef(pub String);

/// The shape of a minted ref, `KIND_NN`, where KIND may itself contain underscores
/// (`EMPLOYEE_ID_01` for an owner-defined kind). Defined once: rehydration, the gate and the
/// boundary check must agree exactly on what a ref looks like, and three copies of a regex are
/// three chances to disagree — which is how `EMPLOYEE_ID_01` briefly failed to round-trip.
pub static REF_PATTERN: once_cell::sync::Lazy<regex::Regex> = once_cell::sync::Lazy::new(|| {
    regex::Regex::new(r"\b[A-Z][A-Z0-9_]*_\d{2,}\b").unwrap()
});

impl std::fmt::Display for EntityRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// What a span of input *is*. Kind drives default sensitivity and firewall policy — an
/// Aadhaar number is treated differently from an organisation name because of what it is,
/// not because of the characters it happens to contain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntityKind {
    Person,
    Organization,
    Location,
    Address,
    Phone,
    Email,
    Aadhaar,
    BankAccount,
    Amount,
    Date,
    Time,
    Document,
    Credential,
    Health,
    /// A tax identifier: India's PAN, or the PAN inside a GSTIN.
    TaxId,
    /// A payment card number (Luhn-valid).
    Card,
    /// A UPI payment address (`name@okaxis`).
    Upi,
    Other(String),
}

impl EntityKind {
    /// The short tag used to mint refs and pseudonyms: `EntityKind::Person` -> `PERSON`.
    pub fn tag(&self) -> String {
        match self {
            EntityKind::Person => "PERSON".into(),
            EntityKind::Organization => "ORG".into(),
            EntityKind::Location => "LOCATION".into(),
            EntityKind::Address => "ADDRESS".into(),
            EntityKind::Phone => "PHONE".into(),
            EntityKind::Email => "EMAIL".into(),
            EntityKind::Aadhaar => "AADHAAR".into(),
            EntityKind::BankAccount => "ACCOUNT".into(),
            EntityKind::Amount => "AMOUNT".into(),
            EntityKind::Date => "DATE".into(),
            EntityKind::Time => "TIME".into(),
            EntityKind::Document => "DOCUMENT".into(),
            EntityKind::Credential => "CREDENTIAL".into(),
            EntityKind::Health => "HEALTH".into(),
            EntityKind::TaxId => "TAX_ID".into(),
            EntityKind::Card => "CARD".into(),
            EntityKind::Upi => "UPI".into(),
            EntityKind::Other(name) => name.to_uppercase(),
        }
    }

    /// The sensitivity a kind carries before any context is considered. The firewall may
    /// raise it, never silently lowers it.
    pub fn base_sensitivity(&self) -> Sensitivity {
        match self {
            EntityKind::Aadhaar | EntityKind::Credential | EntityKind::BankAccount | EntityKind::Card => {
                Sensitivity::Critical
            }
            EntityKind::Address
            | EntityKind::Phone
            | EntityKind::Health
            | EntityKind::TaxId
            | EntityKind::Upi => Sensitivity::High,
            EntityKind::Person | EntityKind::Email | EntityKind::Location => Sensitivity::Medium,
            EntityKind::Organization
            | EntityKind::Amount
            | EntityKind::Date
            | EntityKind::Time
            | EntityKind::Document
            | EntityKind::Other(_) => Sensitivity::Low,
        }
    }
}

/// How much it would matter if this element reached the wrong place.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Sensitivity {
    Low = 0,
    Medium = 1,
    High = 2,
    Critical = 3,
}

/// Whether the *task* actually needs this element. The engine over-extracts; minimization
/// then drops what the task does not need, which is a different and stronger lever than
/// redacting what is sensitive. A phone number can be low-sensitivity for the task at hand
/// and still be dropped simply because scheduling a meeting does not require it.
///
/// `Prohibited` is stronger than `Unnecessary`: the purpose forbids using the element at all,
/// so it is withheld from every AI target, the local model included (see [`crate::necessity`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Relevance {
    Required,
    Helpful,
    Unnecessary,
    Prohibited,
}

/// Byte offsets into the original input. Provenance for audit — where a decision came from —
/// without carrying the text itself into the IR.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Span {
    pub start: usize,
    pub end: usize,
}

/// One classified thing found in the input. Note the absence of a raw value: it is in the
/// vault under [`Entity::id`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Entity {
    pub id: EntityRef,
    pub kind: EntityKind,
    pub sensitivity: Sensitivity,
    pub relevance: Relevance,
    pub confidence: f32,
    pub span: Span,
    /// A coarser, non-identifying stand-in the firewall may expose under a Generalize action
    /// (an address -> "a city", an amount stays itself). `None` when no safe generalization
    /// exists, in which case Generalize degrades to Redact.
    pub generalization: Option<String>,
}

/// A directed link between two entities — "PERSON_01 lives at ADDRESS_01". Relationships are
/// what let the model reason ("remind PERSON_01") without the identities behind the refs.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Relationship {
    pub from: EntityRef,
    pub predicate: String,
    pub to: EntityRef,
}

/// A resolved point in time. `expression` is what the user said ("tomorrow"); `resolved` is
/// the absolute form when it could be pinned down.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Temporal {
    pub expression: String,
    pub resolved: Option<String>,
    pub span: Span,
}

/// The best guess at what the user is trying to do. Drives task-relevance and which
/// permission profile applies.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Intent {
    pub name: String,
    pub confidence: f32,
}

/// The whole governed representation of one input.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ContextIR {
    pub intent: Intent,
    pub entities: Vec<Entity>,
    pub relationships: Vec<Relationship>,
    pub temporal: Vec<Temporal>,
    /// Length of the original input in bytes. Provenance/telemetry that never reveals content.
    pub raw_len: usize,
}

impl ContextIR {
    pub fn entity(&self, id: &EntityRef) -> Option<&Entity> {
        self.entities.iter().find(|e| &e.id == id)
    }
}
