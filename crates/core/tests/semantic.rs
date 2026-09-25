//! Proof that intent classification now matches *meaning*, not literal tokens: every case
//! here shares zero keywords with the patterns that used to be required, and still lands on
//! the right intent — because the words used are folded to the same underlying concept.

use cipher_core::govern;
use cipher_core::{Target, Vault};

fn intent_for(text: &str) -> String {
    let mut vault = Vault::new();
    let (ir, _) = govern(text, Target::LocalModel, &mut vault);
    ir.intent.name
}

/// "wire some cash" shares not one literal word with "transfer"/"₹"/"rupees" — the original
/// keyword set — yet folds to the same money+transfer concept pair.
#[test]
fn paraphrased_transfer_request_is_recognized() {
    assert_eq!(intent_for("Can you wire some cash to my brother?"), "financial_transfer");
    assert_eq!(intent_for("Please pay Priya back for lunch."), "financial_transfer");
}

/// None of these contain "remind" or "reminder".
#[test]
fn paraphrased_reminder_is_recognized() {
    assert_eq!(intent_for("Don't forget to call the dentist tomorrow."), "reminder_creation");
    assert_eq!(intent_for("Ping me about the report at 5."), "reminder_creation");
}

/// None of these contain "schedule", "meeting" or "book".
#[test]
fn paraphrased_scheduling_is_recognized() {
    assert_eq!(intent_for("Let's catch up sometime next week."), "schedule_meeting");
    assert_eq!(intent_for("Can we set up a call with the vendor?"), "schedule_meeting");
}

/// A message with no concept-table coverage and no structural money signal correctly falls
/// through to general_query — semantic matching must not invent an intent from nothing.
#[test]
fn genuinely_unrelated_text_stays_general_query() {
    assert_eq!(intent_for("The weather has been lovely this week."), "general_query");
}

/// The paraphrase win reaches the entities too, not just the intent label: a sentence the old
/// keyword set would have missed entirely still gets its recipient classified and vaulted.
///
/// (This replaced an assertion about the lookup-table planner, which no longer exists — a
/// model plans now. Intent classification survives because it still drives task-relevance,
/// which is what minimization uses.)
#[test]
fn paraphrased_intent_still_classifies_the_people_in_it() {
    let mut vault = Vault::new();
    let (ir, _) = govern("Please wire some cash to Ravi.", Target::LocalModel, &mut vault);
    assert_eq!(ir.intent.name, "financial_transfer");
    assert!(
        ir.entities.iter().any(|e| e.kind == cipher_core::EntityKind::Person),
        "the recipient should still be found: {:?}",
        ir.entities
    );
}

/// A structural money signal still wins even when it contradicts what concept-folding alone
/// would say — the amount regex is a stronger claim than word choice.
#[test]
fn a_bare_amount_is_still_financial_transfer_even_with_no_transfer_wording() {
    assert_eq!(intent_for("₹500 to Ravi please."), "financial_transfer");
}
