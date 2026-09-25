//! Per-target permission profiles — the "privacy budget".
//!
//! The same Context IR is exposed differently to different targets. A local model that never
//! touches the network may see everything; a remote model sees refs and generalizations; a
//! specific tool sees only what it needs to do its job. The firewall computes, for each
//! element and each target, one [`Action`], and the model-facing context is the intersection
//! of *required*, *allowed*, and *minimal*.

use crate::context_ir::{EntityKind, Sensitivity};

/// Where a piece of context is about to go. Each variant carries a different trust level and
/// therefore a different profile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    /// The human on the device, reading a reply on their own screen. The most trusted sink —
    /// they own the data, so outputs to them are re-hydrated to real values, not redacted.
    User,
    /// On-device, no network. The trusted boundary — allowed to see raw values.
    LocalModel,
    /// Off-device inference. Never sees raw sensitive values; refs and generalizations only.
    RemoteModel,
    /// A specific tool, named. Tools get least privilege by default and are widened per name
    /// only where a tool genuinely needs a value to function.
    Tool(String),
}

/// What the firewall does with one element for one target.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// Expose the real value. Reserved for the trusted local boundary.
    Allow,
    /// Expose the opaque ref (`PERSON_01`). The model can reason; it cannot identify.
    Pseudonymize,
    /// Expose a coarser stand-in ("a city"), or Redact if none exists.
    Generalize,
    /// Remove the element entirely, leaving a marker.
    Redact,
    /// Refuse: this element may not go to this target at all, and a request that depends on
    /// it must fail closed rather than proceed without it.
    Block,
}

/// A profile answers one question: for an element of this sensitivity (and optionally this
/// kind), what may this target see?
pub struct Profile {
    target: Target,
}

impl Profile {
    pub fn for_target(target: Target) -> Self {
        Self { target }
    }

    pub fn target(&self) -> &Target {
        &self.target
    }

    /// The core decision. Deliberately deny-by-default as trust decreases: the local model is
    /// permissive, the remote model is strict, tools are strictest and only widened for the
    /// values they must have.
    pub fn action_for(&self, kind: &EntityKind, sensitivity: Sensitivity) -> Action {
        match &self.target {
            // The owner, on their own screen, and the offline local model: both are trusted
            // and may see raw values. For the user this is what makes a reply readable — they
            // see "Ravi", not "PERSON_01".
            Target::User | Target::LocalModel => Action::Allow,

            // Off-device. Critical never leaves in any form; high is generalized or dropped;
            // medium becomes a ref; low passes. This is the row that stops an Aadhaar number
            // or a bank account from ever being tokenized by someone else's model.
            Target::RemoteModel => match sensitivity {
                Sensitivity::Critical => Action::Block,
                Sensitivity::High => Action::Generalize,
                Sensitivity::Medium => Action::Pseudonymize,
                Sensitivity::Low => Action::Allow,
            },

            // Tools get exactly what their job needs and nothing else. A payments tool must
            // resolve the account; a messaging tool must resolve the recipient; neither has
            // any business with the other's secrets. Everything else is blocked.
            Target::Tool(name) => tool_action(name, kind, sensitivity),
        }
    }
}

/// Least-privilege tool policy. A tool is granted a specific kind only when it needs it to
/// function; the grant is expressed as `Allow` because a tool that has been authorised for a
/// value receives the real one (resolved from the vault) at execution time.
fn tool_action(tool: &str, kind: &EntityKind, sensitivity: Sensitivity) -> Action {
    let allowed: &[EntityKind] = match tool {
        // Sends money: needs the source/target accounts and the amount. Nothing else.
        "payments" => &[EntityKind::BankAccount, EntityKind::Amount],
        // Sends a message: needs the recipient and the channel address. Not their finances.
        "messaging" => &[EntityKind::Person, EntityKind::Email, EntityKind::Phone],
        // Puts something on a calendar: people, times, places. No identifiers of record.
        "calendar" => &[
            EntityKind::Person,
            EntityKind::Date,
            EntityKind::Time,
            EntityKind::Location,
        ],
        // Unknown tools get nothing until a profile is written for them.
        _ => &[],
    };
    if allowed.iter().any(|k| k == kind) {
        Action::Allow
    } else if sensitivity >= Sensitivity::High {
        Action::Block
    } else {
        Action::Redact
    }
}
