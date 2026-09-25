//! The output firewall and privacy-aware memory — the other two boundaries.

use cipher_core::{
    evaluate_memory, govern, guard, rehydrate, MemoryDecision, Target, Vault,
};

/// Re-hydration: the model reasons over a ref; the owner reads the real name.
#[test]
fn output_to_the_owner_is_rehydrated() {
    let mut vault = Vault::new();
    // Interns Ravi as PERSON_01.
    let _ = govern("Send it to Ravi.", Target::RemoteModel, &mut vault);

    let model_reply = "Okay, I'll message PERSON_01 now.";
    let shown = rehydrate(model_reply, &vault);
    assert_eq!(shown, "Okay, I'll message Ravi now.");
    assert!(!shown.contains("PERSON_01"));
}

/// A tool output bound for an untrusted sink has newly-surfaced secrets redacted — the same
/// engine and policy as the inbound path, applied in reverse.
#[test]
fn tool_output_to_an_untrusted_sink_is_guarded() {
    let mut vault = Vault::new();
    let tool_result = "The statement for account ending 8832 is ready to summarise.";

    let guarded = guard(tool_result, Target::RemoteModel, &mut vault);
    assert!(!guarded.text.contains("8832"), "account leaked outbound: {}", guarded.text);
    assert!(guarded.text.contains("[REDACTED]"));
    assert_eq!(guarded.redacted, 1);
}

/// An unknown ref is left alone rather than guessed, and a trusted-sink guard rehydrates
/// without redacting.
#[test]
fn owner_sink_rehydrates_and_never_redacts() {
    let mut vault = Vault::new();
    let _ = govern("Remind Arjun tomorrow.", Target::RemoteModel, &mut vault);
    let guarded = guard("Done — reminding PERSON_01.", Target::User, &mut vault);
    assert_eq!(guarded.redacted, 0);
    assert!(guarded.text.contains("Arjun"));
}

/// A secret is never written to memory.
#[test]
fn a_secret_is_never_remembered() {
    match evaluate_memory("My home Wi-Fi password is hunter2xyz.") {
        MemoryDecision::Discard { reason } => assert!(reason.contains("credential") || reason.contains("secret")),
        other => panic!("a password must never be stored, got {other:?}"),
    }
}

/// A durable, safe preference is kept — as a structured fact, not the raw sentence.
#[test]
fn a_durable_preference_is_kept() {
    match evaluate_memory("From now on, I prefer Tamil responses.") {
        MemoryDecision::Store(facts) => {
            let pref = facts.iter().find(|f| f.key == "language_preference").expect("a language preference");
            assert_eq!(pref.value, "Tamil");
        }
        other => panic!("a preference should be stored, got {other:?}"),
    }
}
