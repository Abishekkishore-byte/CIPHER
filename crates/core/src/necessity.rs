//! The Necessity Engine (blueprint §8): does *this purpose*, at *this stage of the workflow*,
//! need *this kind* of value?
//!
//! The context engine already assigns a first-pass [`Relevance`] from the detected intent.
//! This module adds the two things a single pass cannot express:
//!
//! * **`Prohibited`** — not "unneeded" but "must not be used for this purpose at all". Medical
//!   information has no place in a payment, whatever the input happened to contain. The
//!   firewall withholds a prohibited element from every AI target, including the trusted local
//!   model: being on-device is a statement about *where* data goes, not about *whether this
//!   task may use it*.
//! * **Conditional necessity** — the same account number is unnecessary while the beneficiary
//!   is being verified and required at the moment of transfer. Necessity is re-assessed per
//!   [`Stage`], so the account simply is not exposed during verification.
//!
//! The tables are deliberately small and closed. An unknown purpose changes nothing: this
//! engine narrows what the first pass decided, it never invents requirements for tasks it does
//! not understand.

use serde::{Deserialize, Serialize};

use crate::context_ir::{ContextIR, EntityKind, Relevance};
use crate::rights::Purpose;

/// Where a task is in its workflow.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// Working out what to do. The model reasons about the request.
    Plan,
    /// Checking the facts before acting — who the beneficiary is, whether a slot is free.
    Verify,
    /// The action itself.
    Execute,
}

/// What `purpose` at `stage` makes of a value of `kind`, or `None` when this table has no
/// opinion and the first-pass relevance stands.
pub fn assess(purpose: &Purpose, stage: Stage, kind: &EntityKind) -> Option<Relevance> {
    use EntityKind as K;
    use Relevance::*;
    match purpose.as_str() {
        "payment" => Some(match (kind, stage) {
            (K::Health | K::Credential, _) => Prohibited,
            (K::Address | K::Aadhaar | K::Phone | K::Email, _) => Unnecessary,
            (K::Amount, _) => Required,
            // §8: "unnecessary for payment verification → required for actual transfer".
            (K::BankAccount, Stage::Execute) => Required,
            (K::BankAccount, Stage::Plan | Stage::Verify) => Unnecessary,
            (K::Person, Stage::Verify) => Required,
            (K::Person, _) => Helpful,
            _ => return None,
        }),
        "scheduling" => Some(match kind {
            K::Health | K::BankAccount | K::Aadhaar | K::Credential => Prohibited,
            K::Phone | K::Organization | K::Address => Unnecessary,
            K::Person | K::Date | K::Time => Required,
            K::Location => Helpful,
            _ => return None,
        }),
        "communication" => Some(match kind {
            K::BankAccount | K::Aadhaar | K::Credential => Prohibited,
            K::Person => Required,
            _ => return None,
        }),
        _ => None,
    }
}

/// Re-assess every entity in `ir` for `purpose` at `stage`. Returns how many changed.
pub fn apply(ir: &mut ContextIR, purpose: &Purpose, stage: Stage) -> usize {
    let mut changed = 0;
    for entity in &mut ir.entities {
        if let Some(relevance) = assess(purpose, stage, &entity.kind) {
            if relevance != entity.relevance {
                entity.relevance = relevance;
                changed += 1;
            }
        }
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payment() -> Purpose {
        Purpose::new("payment").unwrap()
    }

    #[test]
    fn the_blueprint_payment_table() {
        let p = payment();
        let at = |k: EntityKind| assess(&p, Stage::Execute, &k).unwrap();
        assert_eq!(at(EntityKind::Person), Relevance::Helpful);
        assert_eq!(at(EntityKind::BankAccount), Relevance::Required);
        assert_eq!(at(EntityKind::Amount), Relevance::Required);
        assert_eq!(at(EntityKind::Address), Relevance::Unnecessary);
        assert_eq!(at(EntityKind::Health), Relevance::Prohibited);
    }

    #[test]
    fn an_account_is_unnecessary_to_verify_and_required_to_transfer() {
        let p = payment();
        assert_eq!(assess(&p, Stage::Verify, &EntityKind::BankAccount), Some(Relevance::Unnecessary));
        assert_eq!(assess(&p, Stage::Execute, &EntityKind::BankAccount), Some(Relevance::Required));
    }

    #[test]
    fn an_unknown_purpose_changes_nothing() {
        let q = Purpose::new("legal_review").unwrap();
        assert_eq!(assess(&q, Stage::Execute, &EntityKind::Health), None);
    }
}
