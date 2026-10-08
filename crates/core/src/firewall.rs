//! The Privacy Firewall — the transform at the centre of the system.
//!
//! Given a [`ContextIR`] and a [`Profile`] for one target, it produces the *exposed context*:
//! the only thing that target is allowed to see. Two mechanisms combine, and they are
//! deliberately different:
//!
//!   * **Minimization** drops what the task does not need ([`Relevance::Unnecessary`]),
//!     however harmless it is. Scheduling a meeting does not need a phone number, so the
//!     phone number does not go — sensitivity never enters into it.
//!   * **Classification** decides, for what remains, how much of each element a target may
//!     see — allow, pseudonymize, generalize, redact, or block.
//!
//! The result is the intersection the spec describes: `required ∩ allowed ∩ minimal`. And it
//! **fails closed**: if an element the task requires is blocked for this target, the whole
//! exposure to that target is denied rather than quietly proceeding without it.

use crate::context_ir::{ContextIR, EntityKind, EntityRef, Relevance, Sensitivity};
use crate::policy::{Action, Profile, Target};
use crate::vault::Vault;

/// One element as a target is permitted to see it.
#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct ExposedEntity {
    pub reference: EntityRef,
    pub kind: EntityKind,
    pub sensitivity: Sensitivity,
    pub action: Action,
    /// What the target actually sees for this element: the real value (Allow, resolved from
    /// the vault), the ref string (Pseudonymize), a coarser stand-in (Generalize), or nothing
    /// (Redact/Block).
    pub shown: Option<String>,
}

/// Everything one target may see for one turn, plus the record of what was withheld and why.
#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct ExposedContext {
    pub intent: String,
    pub entities: Vec<ExposedEntity>,
    pub temporal: Vec<String>,
    /// Refs dropped by minimization (task did not need them).
    pub minimized_away: Vec<EntityRef>,
    /// Refs the policy blocked outright.
    pub blocked: Vec<EntityRef>,
    /// Refs the task's purpose forbids using at all ([`Relevance::Prohibited`]).
    pub prohibited: Vec<EntityRef>,
    /// False when a required element was blocked: the request must not proceed to this target.
    pub permitted: bool,
    pub denial_reason: Option<String>,
}

/// Apply minimization and per-element classification for one target.
pub fn expose(ir: &ContextIR, profile: &Profile, vault: &Vault) -> ExposedContext {
    let mut entities = Vec::new();
    let mut minimized_away = Vec::new();
    let mut blocked = Vec::new();
    let mut prohibited = Vec::new();
    let mut permitted = true;
    let mut denial_reason = None;

    for entity in &ir.entities {
        // 0. Purpose prohibition — for every AI target, the trusted local model included. Only
        //    the owner, reading their own data on their own screen, is exempt.
        if entity.relevance == Relevance::Prohibited && profile.target() != &Target::User {
            prohibited.push(entity.id.clone());
            continue;
        }

        // 1. Minimization — independent of sensitivity.
        if entity.relevance == Relevance::Unnecessary {
            minimized_away.push(entity.id.clone());
            continue;
        }

        // 2. Classification for this target.
        let action = profile.action_for(&entity.kind, entity.sensitivity);

        if action == Action::Block {
            blocked.push(entity.id.clone());
            // Fail closed only when the blocked element was actually required. A blocked
            // *nice-to-have* is fine to simply omit; a blocked *requirement* means this
            // target cannot safely do the job.
            if entity.relevance == Relevance::Required {
                permitted = false;
                denial_reason = Some(format!(
                    "{} is required for this task but may not be exposed to this target",
                    entity.kind.tag()
                ));
            }
            continue;
        }

        let shown = match action {
            Action::Allow => vault.resolve(&entity.id).map(|v| v.value.clone()),
            Action::Pseudonymize => Some(entity.id.0.clone()),
            Action::Generalize => entity
                .generalization
                .clone()
                .or_else(|| Some("[generalized]".into())),
            Action::Redact => None,
            Action::Block => unreachable!("handled above"),
        };

        entities.push(ExposedEntity {
            reference: entity.id.clone(),
            kind: entity.kind.clone(),
            sensitivity: entity.sensitivity,
            action,
            shown,
        });
    }

    ExposedContext {
        intent: ir.intent.name.clone(),
        entities,
        temporal: ir.temporal.iter().map(|t| t.expression.clone()).collect(),
        minimized_away,
        blocked,
        prohibited,
        permitted,
        denial_reason,
    }
}
