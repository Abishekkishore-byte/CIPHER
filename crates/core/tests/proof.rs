//! The invention, proven on the spec's own examples.
//!
//! Each test asserts the property that matters, not an exact string: that a raw secret never
//! appears in what a remote model would see, that the task still gets done through a trusted
//! local tool, and that irrelevant detail is dropped before it can travel.

use cipher_core::{govern, render, resolve_for_execution, EntityKind, Target, Vault};

/// The Aadhaar message: BLOCK the identifier, pseudonymize the person, generalize the address.
/// The remote model gets enough to act ("message PERSON_01") and none of the raw identity.
#[test]
fn aadhaar_is_blocked_person_pseudonymized_address_generalized() {
    let input =
        "My Aadhaar number is 1234 5678 9012. Send it to Ravi and tell him I live at 42 MG Road, Chennai.";
    let mut vault = Vault::new();

    let (ir, exposed) = govern(input, Target::RemoteModel, &mut vault);
    let prompt = render::to_prompt(&exposed);

    // The raw Aadhaar digits never reach the remote model, in any form.
    assert!(!prompt.contains("1234 5678 9012"), "Aadhaar leaked to remote:\n{prompt}");
    assert!(!prompt.contains("5678"), "Aadhaar fragment leaked:\n{prompt}");
    // ...and it was a deliberate BLOCK, not an accident.
    assert_eq!(exposed.blocked.len(), 1, "expected exactly the Aadhaar blocked");

    // The person is present but only as a ref — the model can act on PERSON_01, not on Ravi.
    assert!(prompt.contains("PERSON_01"));
    assert!(!prompt.contains("Ravi"), "person identity leaked:\n{prompt}");

    // The address is coarsened, not exact.
    assert!(prompt.contains("a city"));
    assert!(!prompt.contains("MG Road"), "street address leaked:\n{prompt}");

    // The Context IR itself carries no raw values — the vault does.
    let ir_json = serde_json::to_string(&ir).unwrap();
    assert!(!ir_json.contains("1234"), "raw value found inside the Context IR");
    assert!(!ir_json.contains("Ravi"));
    assert!(vault.len() >= 3, "vault should hold the raw aadhaar, person and address");
}

/// The transfer: the remote model CANNOT do it (the account is required but must be blocked),
/// so the request to a remote model fails closed — while the local payments tool receives the
/// real account and amount, resolved from the vault, and can execute.
#[test]
fn transfer_fails_closed_remotely_but_a_trusted_tool_can_execute() {
    let input = "Send ₹25,000 from my HDFC account to Ravi's account ending 8832.";
    let mut vault = Vault::new();

    // Remote model: required account is Critical -> Block -> whole exposure denied.
    let (_ir, remote) = govern(input, Target::RemoteModel, &mut vault);
    assert!(!remote.permitted, "a remote model must not be able to move money");
    assert!(remote.denial_reason.is_some());
    let remote_prompt = render::to_prompt(&remote);
    assert!(!remote_prompt.contains("8832"), "account leaked to remote:\n{remote_prompt}");
    assert!(!remote_prompt.contains("HDFC"), "bank leaked to remote:\n{remote_prompt}");

    // Payments tool: authorised for exactly account + amount, resolved to real values.
    let (_ir2, payments) = govern(input, Target::Tool("payments".into()), &mut vault);
    assert!(payments.permitted, "the payments tool should be able to proceed");
    let resolved = resolve_for_execution(&payments, &vault);
    let has_account = resolved
        .iter()
        .any(|(k, v)| *k == EntityKind::BankAccount && v.contains("8832"));
    let has_amount = resolved
        .iter()
        .any(|(k, v)| *k == EntityKind::Amount && v.contains("25,000"));
    assert!(has_account, "payments tool must resolve the real account: {resolved:?}");
    assert!(has_amount, "payments tool must resolve the real amount: {resolved:?}");
}

/// The reminder: minimization drops the phone number, employer and city — the task never
/// needed them — so they cannot leak because they never travel at all.
#[test]
fn reminder_minimizes_away_irrelevant_detail() {
    let input = "My friend Arjun, whose number is 9876543210, who works at XYZ and lives in Chennai, asked me yesterday to remind him tomorrow at 6 PM to send the documents to my personal email.";
    let mut vault = Vault::new();

    let (_ir, exposed) = govern(input, Target::RemoteModel, &mut vault);
    let prompt = render::to_prompt(&exposed);

    // Dropped by minimization, so absent from what travels.
    assert!(!prompt.contains("9876543210"), "phone leaked:\n{prompt}");
    assert!(!prompt.contains("XYZ"), "employer leaked:\n{prompt}");
    assert!(!prompt.contains("Chennai"), "city leaked:\n{prompt}");
    assert!(exposed.minimized_away.len() >= 3, "expected phone, employer and city dropped");

    // What the task needs survives: the person (as a ref) and the timing.
    assert!(prompt.contains("PERSON_01"));
    assert!(prompt.to_lowercase().contains("tomorrow"));
}

/// The trusted local boundary sees everything — that is the point of a capable on-device
/// model, and the reason privacy here is a routing decision, not blanket encryption.
#[test]
fn the_local_model_is_the_trusted_boundary() {
    let input = "Send ₹25,000 from my HDFC account to Ravi's account ending 8832.";
    let mut vault = Vault::new();
    let (_ir, local) = govern(input, Target::LocalModel, &mut vault);
    let prompt = render::to_prompt(&local);
    assert!(local.permitted);
    assert!(prompt.contains("8832"), "the local model should see the real account:\n{prompt}");
}
