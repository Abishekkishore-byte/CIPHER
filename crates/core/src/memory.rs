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

// "remember that …", "always …", "never …", "I prefer …", "from now on …": the owner stating
// something meant to last.
static RE_DURABLE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)^\s*(?:please\s+)?(?:remember(?:\s+that)?|from now on|always|never|i (?:always |usually )?prefer|we (?:always|never) use|our [a-z ]{1,30} is)\b[\s,:]*(.{4,240}?)[.!]?\s*$").unwrap()
});

/// A memory worth *suggesting* from something the owner said, or `None`. Never stored on its
/// own: the owner approves each one. A turn holding a secret or a sensitive identifier is never
/// suggested, whatever it says (see [`evaluate`]).
pub fn suggest(text: &str) -> Option<String> {
    let line = text.lines().find(|l| !l.trim().is_empty())?.trim();
    if line.len() > 300 {
        return None;
    }
    if let MemoryDecision::Discard { reason } = evaluate(line) {
        if reason != "nothing durable to remember" {
            return None;
        }
    }
    if let MemoryDecision::Store(facts) = evaluate(line) {
        if let Some(f) = facts.first() {
            return Some(format!("Reply in {}.", f.value));
        }
    }
    let caps = RE_DURABLE.captures(line)?;
    let lead = line[..caps.get(1)?.start()].trim().to_lowercase();
    let body = caps[1].trim();
    let fact = if lead.starts_with("always") || lead.starts_with("never") {
        format!("{}{}", if lead.starts_with("always") { "Always " } else { "Never " }, body)
    } else if lead.contains("prefer") {
        format!("The owner prefers {body}")
    } else if lead.starts_with("our") || lead.starts_with("we") {
        line.trim_end_matches(['.', '!']).to_string()
    } else {
        let mut c = body.chars();
        c.next().map(|f| f.to_uppercase().collect::<String>() + c.as_str()).unwrap_or_default()
    };
    Some(fact.trim_end_matches(['.', '!']).to_string() + ".")
}

#[cfg(test)]
mod suggest_tests {
    use super::suggest;

    #[test]
    fn durable_statements_become_suggestions() {
        assert_eq!(suggest("Remember that our staging server is staging.internal").as_deref(), Some("Our staging server is staging.internal."));
        assert_eq!(suggest("Always write tests with pytest").as_deref(), Some("Always write tests with pytest."));
        assert_eq!(suggest("I prefer tabs over spaces").as_deref(), Some("The owner prefers tabs over spaces."));
        assert_eq!(suggest("please reply in Tamil").as_deref(), Some("Reply in Tamil."));
    }

    #[test]
    fn ordinary_requests_and_secrets_are_never_suggested() {
        assert_eq!(suggest("What is in config.py?"), None);
        assert_eq!(suggest("Fix the failing test"), None);
        assert_eq!(suggest("Remember that my password is hunter2"), None);
        assert_eq!(suggest("Always use the API key sk-live-4f8a2bd91c7e5506"), None);
        assert_eq!(suggest("Remember my phone number is +91 98765 43210"), None);
    }
}
