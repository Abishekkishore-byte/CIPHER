//! See the transform. Run: `cargo run --example demo`
//!
//! For each input it shows the same governed context exposed to three different targets — a
//! remote model, the trusted local model, and the tool that will actually act — so the point
//! is visible: one representation, three permitted views, raw data separated throughout.

use cipher_core::{evaluate_memory, govern, guard, rehydrate, render, resolve_for_execution};
use cipher_core::{MemoryDecision, Target, Vault};

fn main() {
    show(
        "Aadhaar + identity",
        "My Aadhaar number is 1234 5678 9012. Send it to Ravi and tell him I live at 42 MG Road, Chennai.",
        &[Target::RemoteModel],
    );
    show(
        "Money transfer",
        "Send ₹25,000 from my HDFC account to Ravi's account ending 8832.",
        &[Target::RemoteModel, Target::Tool("payments".into())],
    );
    show(
        "Reminder (minimization)",
        "My friend Arjun, whose number is 9876543210, who works at XYZ and lives in Chennai, asked me yesterday to remind him tomorrow at 6 PM to send the documents to my personal email.",
        &[Target::RemoteModel],
    );
    show_output_boundary();
    show_memory();
}

/// The output side: a model's own reply is governed too. The owner reads real names; an
/// untrusted sink downstream of the same reply gets anything sensitive stripped, using the
/// SAME engine and policy as the inbound path — the boundary is bidirectional, not a one-way
/// gate at the prompt.
fn show_output_boundary() {
    println!("\n=== Output boundary (a reply, going two directions) ===");
    let mut vault = Vault::new();
    let _ = govern("Send it to Ravi at account ending 8832.", Target::RemoteModel, &mut vault);

    let model_reply = "Done — I've messaged PERSON_01 about account ending 8832.";
    println!("MODEL'S OWN REPLY (refs, not real values):\n  {model_reply}");

    let to_owner = rehydrate(model_reply, &vault);
    println!("\n  --- shown to the OWNER (rehydrated) ---\n    {to_owner}");

    let mut vault2 = Vault::new();
    let _ = govern("Send it to Ravi at account ending 8832.", Target::RemoteModel, &mut vault2);
    let guarded = guard(model_reply, Target::RemoteModel, &mut vault2);
    println!(
        "\n  --- forwarded to an UNTRUSTED SINK (guarded, {} redaction(s)) ---\n    {}",
        guarded.redacted, guarded.text
    );
}

/// What gets remembered. A secret is discarded outright; a durable, safe preference is kept
/// as a small structured fact — never the sentence that carried it.
fn show_memory() {
    println!("\n=== Memory (what's worth keeping) ===");
    for text in [
        "My home Wi-Fi password is hunter2xyz.",
        "From now on, I prefer Tamil responses.",
    ] {
        println!("\nTURN: {text}");
        match evaluate_memory(text) {
            MemoryDecision::Discard { reason } => println!("  >> DISCARDED — {reason}"),
            MemoryDecision::Store(facts) => {
                for f in facts {
                    println!("  >> STORED as a fact: {} = {}", f.key, f.value);
                }
            }
        }
    }
}

fn show(title: &str, input: &str, targets: &[Target]) {
    println!("\n=== {title} ===");
    println!("RAW INPUT:\n  {input}");
    let mut vault = Vault::new();

    for target in targets {
        // Fresh vault per target keeps the demo output self-contained; a session would share
        // one vault so refs stay stable across turns.
        let mut v = Vault::new();
        let (_ir, exposed) = govern(input, target.clone(), &mut v);
        let label = match target {
            Target::User => "OWNER sees".to_string(),
            Target::RemoteModel => "REMOTE MODEL sees".to_string(),
            Target::LocalModel => "LOCAL MODEL sees".to_string(),
            Target::Tool(name) => format!("TOOL '{name}' resolves"),
        };
        println!("\n  --- {label} ---");
        for line in render::to_prompt(&exposed).lines() {
            println!("    {line}");
        }
        if !exposed.permitted {
            println!("    >> DENIED: {}", exposed.denial_reason.clone().unwrap_or_default());
        }
        if let Target::Tool(_) = target {
            let resolved = resolve_for_execution(&exposed, &v);
            println!("    >> executes with real values: {:?}", resolved
                .iter()
                .map(|(k, val)| format!("{}={}", k.tag(), val))
                .collect::<Vec<_>>());
        }
        // keep `vault` referenced so a session-style variant is easy to switch to
        let _ = &mut vault;
    }
}
