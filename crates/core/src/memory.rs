//! Privacy applied to what the system *remembers*.
//!
//! Storing raw conversation is how assistants accumulate a liability. Here a turn is not
//! stored as text; it is classified first. Two questions, in order:
//!
//!   1. Does it contain a secret? A Wi-Fi password, an Aadhaar number, an account, a one-time
//!      code — these are never worth the risk of persisting, so the turn is discarded.
//!   2. Is anything in it *durable and safe*? A stated preference ("reply in Tamil") is worth
//!      keeping as a small structured fact, not as the sentence that carried it.
//!
//! Everything else is forgotten by default. Memory is opt-in on worthiness, not opt-out on
//! sensitivity — the safest datum is the one never written down.

use once_cell::sync::Lazy;
use regex::Regex;

use crate::context_ir::EntityKind;
use crate::engine;
use crate::vault::Vault;

// Words whose presence means "there is a secret here", regardless of the value's shape.
static RE_SECRET: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)\b(password|passcode|pin|otp|cvv|secret|api[\s-]?key|credential)s?\b").unwrap()
});
// "prefer Tamil", "respond in English", "reply in Tamil" — a durable language preference.
static RE_PREF_LANG: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i:prefer|respond|reply|speak|answer)[a-z]*\s+(?:me\s+)?(?:in\s+)?([A-Z][a-z]+)")
        .unwrap()
});

/// A small, durable thing worth keeping. Not a sentence — a key/value the system chose to
/// remember because it will still be true tomorrow.
#[derive(Clone, Debug, PartialEq)]
pub struct MemoryFact {
    pub key: String,
    pub value: String,
}

/// The outcome of classifying one turn for memory.
#[derive(Clone, Debug, PartialEq)]
pub enum MemoryDecision {
    Store(Vec<MemoryFact>),
    Discard { reason: String },
}

/// Decide whether — and what — to remember from a turn.
pub fn evaluate(text: &str) -> MemoryDecision {
    // 1. A secret is never persisted, whatever else the turn contains.
    if RE_SECRET.is_match(text) {
        return MemoryDecision::Discard {
            reason: "contains a credential or secret".into(),
        };
    }

    // Sensitive identifiers found by the same engine used everywhere else also bar storage.
    let mut probe = Vault::new();
    let ir = engine::analyze(text, &mut probe);
    if ir.entities.iter().any(|e| {
        matches!(
            e.kind,
            EntityKind::Aadhaar
                | EntityKind::BankAccount
                | EntityKind::Credential
                | EntityKind::Phone
        )
    }) {
        return MemoryDecision::Discard {
            reason: "contains sensitive identifiers".into(),
        };
    }

    // 2. Keep durable, safe preferences as structured facts.
    let mut facts = Vec::new();
    if let Some(caps) = RE_PREF_LANG.captures(text) {
        facts.push(MemoryFact {
            key: "language_preference".into(),
            value: caps[1].to_string(),
        });
    }

    if facts.is_empty() {
        MemoryDecision::Discard {
            reason: "nothing durable to remember".into(),
        }
    } else {
        MemoryDecision::Store(facts)
    }
}
