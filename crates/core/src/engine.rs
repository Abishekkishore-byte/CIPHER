//! The Context Engine: raw input -> [`ContextIR`].
//!
//! It over-extracts on purpose. Every plausible entity, intent and time is pulled out and
//! classified; *minimization* downstream decides what the task actually needs. As each raw
//! value is found it is interned into the [`Vault`] and replaced in the IR by its ref, so the
//! structure that leaves this function already holds no raw personal data.
//!
//! v1 uses deterministic patterns (the shape of an Aadhaar number, an amount, "works at X").
//! That is enough to prove the pipeline and to be auditable; a later pass can swap the
//! extractor for an on-device semantic model behind this same interface without any other
//! part of the system noticing.

use once_cell::sync::Lazy;
use regex::Regex;

use crate::semantic;

use crate::context_ir::{
    ContextIR, Entity, EntityKind, Intent, Relationship, Relevance, Span, Temporal,
};
use crate::vault::Vault;

static RE_AADHAAR: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b\d{4}\s?\d{4}\s?\d{4}\b").unwrap());
static RE_AMOUNT: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?:₹|Rs\.?\s?)[\d,]+(?:\.\d+)?").unwrap());
// "account ending 8832" (natural phrasing) and "account 8832" (what a tool's own confirmation
// message says back) both name the same kind of thing and must both be caught — the output
// firewall re-analyzes tool text with this exact engine, so a pattern too narrow for the
// tool's own phrasing is a real leak, not a cosmetic gap.
static RE_ACCOUNT_SUFFIX: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)account\s+(?:ending\s+)?(\d{3,4})\b").unwrap());
// Case-insensitivity is scoped to the *keywords* with (?i:...); the captured value stays
// case-sensitive, so `[A-Z]` really means "a capital letter" (a name, a place) and does not
// silently match lowercase — the bug that first turned "remind him" into a person.
static RE_NAMED_ACCOUNT: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\b([A-Z]{2,5})\s+(?i:account)\b").unwrap());
// Ten digits as people write them: `9876543210`, `+91 98765 43210`, `+919876543210`,
// `98765-43210`, `555-123-4567`, `(555) 123-4567`. Aadhaar is extracted before these, so its
// 4-4-4 grouping is never read as a phone — except that a number led by `+` and a country
// code is a phone, never an Aadhaar, so that form is taken before Aadhaar can claim
// `+919876543210`'s twelve digits.
static RE_PHONE_INTERNATIONAL: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\+\d{1,3}[\s-]?(?:\d{5}[\s-]?\d{5}|\d{3}[\s-]?\d{3}[\s-]?\d{4})\b").unwrap()
});
static RE_PHONE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\b(?:\d{5}[\s-]?\d{5}|\d{3}[\s-]?\d{3}[\s-]?\d{4})\b|\(\d{3}\)\s?\d{3}[\s-]?\d{4}\b").unwrap()
});
static RE_EMAIL: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b").unwrap());
static RE_PERSONAL_EMAIL: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i:(?:my\s+)?personal\s+email)").unwrap());
// "to Ravi", "with Priya", "friend Arjun", "remind Arjun" — a name after a linking word.
static RE_PERSON: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\b(?i:to|with|friend|remind|tell|for)\s+([A-Z][a-z]+)").unwrap()
});
static RE_ORG: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\b(?i:works?\s+at)\s+([A-Z][\w&]+)").unwrap());
static RE_LOCATION: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\b(?i:lives?\s+in)\s+([A-Z][a-z]+)").unwrap());
// "live at 42 MG Road, Chennai" — a street address.
static RE_ADDRESS: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\b(?i:lives?\s+at)\s+([0-9][^.,]*(?:,\s*[A-Z][a-z]+)?)").unwrap()
});
static RE_TEMPORAL: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)\b(today|tomorrow|yesterday|tonight|next week|(?:at\s+)?\d{1,2}\s?(?:am|pm)|\d{1,2}:\d{2})\b").unwrap()
});

/// Public entry point: govern one input into a [`ContextIR`], interning secrets into `vault`.
pub fn analyze(input: &str, vault: &mut Vault) -> ContextIR {
    let intent = detect_intent(input);
    let mut entities: Vec<Entity> = Vec::new();
    let mut claimed: Vec<(usize, usize)> = Vec::new(); // spans already taken, to avoid overlap

    // Order matters: the most specific / most sensitive patterns first, so a 12-digit Aadhaar
    // is never mistaken for a phone number and a named account is not re-read as an org.
    extract(input, &RE_PHONE_INTERNATIONAL, EntityKind::Phone, None, vault, &mut entities, &mut claimed, 0);
    extract(input, &RE_AADHAAR, EntityKind::Aadhaar, None, vault, &mut entities, &mut claimed, 0);
    extract_group(input, &RE_ACCOUNT_SUFFIX, EntityKind::BankAccount, vault, &mut entities, &mut claimed);
    extract(input, &RE_NAMED_ACCOUNT, EntityKind::BankAccount, None, vault, &mut entities, &mut claimed, 0);
    extract(input, &RE_AMOUNT, EntityKind::Amount, Some("an amount".into()), vault, &mut entities, &mut claimed, 0);
    extract(input, &RE_PHONE, EntityKind::Phone, None, vault, &mut entities, &mut claimed, 0);
    extract(input, &RE_EMAIL, EntityKind::Email, None, vault, &mut entities, &mut claimed, 0);
    extract(input, &RE_PERSONAL_EMAIL, EntityKind::Email, Some("an email channel".into()), vault, &mut entities, &mut claimed, 0);
    extract_group(input, &RE_ADDRESS, EntityKind::Address, vault, &mut entities, &mut claimed);
    extract_group(input, &RE_ORG, EntityKind::Organization, vault, &mut entities, &mut claimed);
    extract_group(input, &RE_LOCATION, EntityKind::Location, vault, &mut entities, &mut claimed);
    extract_group(input, &RE_PERSON, EntityKind::Person, vault, &mut entities, &mut claimed);

    let temporal = extract_temporal(input);

    // Task-relevance is assigned last, once intent and every entity are known.
    for entity in &mut entities {
        entity.relevance = relevance_for(&intent.name, &entity.kind);
    }

    ContextIR {
        intent,
        entities,
        relationships: Vec::new(), // v1: relationships are inferred by the firewall demo, not extracted
        temporal,
        raw_len: input.len(),
    }
}

fn detect_intent(input: &str) -> Intent {
    // A structural signal overrides everything: an actual currency marker or a parsed
    // amount is a stronger claim to "this is a transfer" than any word choice, folded or
    // not, and money can be described with wording the concept table hasn't seen yet.
    if input.contains('₹') || input.to_lowercase().contains("rupees") || RE_AMOUNT.is_match(input) {
        return Intent { name: "financial_transfer".into(), confidence: 0.95 };
    }

    // The primary path: concept-folded semantic matching (semantic::classify) rather than
    // literal keyword `contains()`. This is what lets "wire some cash to my brother" reach
    // financial_transfer with none of the old literal keywords present — see semantic.rs.
    if let Some((name, coverage)) = semantic::classify(input) {
        // Scale into the same confidence band the old keyword checks used, so downstream
        // consumers that threshold on confidence see no discontinuity from this change.
        return Intent { name: name.into(), confidence: 0.75 + 0.2 * coverage.min(1.0) };
    }

    // Fallback net: phrasing the concept table does not yet cover but a plain literal check
    // still catches. Kept narrow and last so semantic matching is genuinely the primary path,
    // not a layer sitting in front of the old behaviour unchanged.
    let low = input.to_lowercase();
    let (name, confidence) = if low.contains("remind") {
        ("reminder_creation", 0.7)
    } else if low.contains("schedule") || low.contains("meeting") || low.contains("book") {
        ("schedule_meeting", 0.7)
    } else if low.contains("find") || low.contains("search") {
        ("find_document", 0.7)
    } else if low.contains("send") || low.contains("message") || low.contains("dm ") {
        // Deliberately NOT bare "tell": "tell me a story" is conversation, not messaging.
        // "tell <name> ..." is still caught — RE_PERSON extracts the recipient regardless of
        // which intent wins, and "tell Ravi to call me" also contains no verb this branch
        // needs, so it correctly falls through to general_query, which is the honest answer
        // when nothing more specific fired.
        ("send_message", 0.65)
    } else {
        ("general_query", 0.4)
    };
    Intent { name: name.into(), confidence }
}

/// Task-relevance, in three bands. `Required` elements must be present for the task and a
/// target that cannot receive one fails closed. `Unnecessary` elements are dropped by
/// minimization *regardless of sensitivity* — the strongest privacy lever, because the safest
/// datum is the one that never travels. Everything else is `Helpful`: it may be part of the
/// content or useful colour, so it reaches the firewall to be classified rather than dropped.
///
/// The distinction that matters: a reminder does not need the subject's phone number, so it is
/// `Unnecessary` and minimized; a message whose *content* is an Aadhaar number keeps that
/// number as `Helpful` so the firewall can *block* it — a different, visible decision.
fn relevance_for(intent: &str, kind: &EntityKind) -> Relevance {
    let required: &[EntityKind] = match intent {
        "financial_transfer" => &[EntityKind::Amount, EntityKind::BankAccount, EntityKind::Person],
        "reminder_creation" => &[EntityKind::Person, EntityKind::Date, EntityKind::Time, EntityKind::Email, EntityKind::Document],
        "schedule_meeting" => &[EntityKind::Person, EntityKind::Date, EntityKind::Time, EntityKind::Location],
        "send_message" => &[EntityKind::Person],
        _ => &[],
    };
    // Kinds the task provably does not need, so they are dropped whatever they are.
    let unnecessary: &[EntityKind] = match intent {
        "reminder_creation" => &[
            EntityKind::Phone,
            EntityKind::Organization,
            EntityKind::Location,
            EntityKind::Address,
        ],
        "schedule_meeting" => &[EntityKind::Phone, EntityKind::Organization],
        _ => &[],
    };
    if required.iter().any(|k| k == kind) {
        Relevance::Required
    } else if unnecessary.iter().any(|k| k == kind) {
        Relevance::Unnecessary
    } else {
        Relevance::Helpful
    }
}

#[allow(clippy::too_many_arguments)]
fn extract(
    input: &str,
    re: &Regex,
    kind: EntityKind,
    generalization: Option<String>,
    vault: &mut Vault,
    out: &mut Vec<Entity>,
    claimed: &mut Vec<(usize, usize)>,
    _reserved: usize,
) {
    for m in re.find_iter(input) {
        if overlaps(claimed, m.start(), m.end()) {
            continue;
        }
        claimed.push((m.start(), m.end()));
        push_entity(vault, out, kind.clone(), m.as_str().trim(), m.start(), m.end(), generalization.clone());
    }
}

/// Like [`extract`] but the value is capture group 1, while the claimed span covers the whole
/// match (so "works at XYZ" is consumed but only "XYZ" is interned).
fn extract_group(
    input: &str,
    re: &Regex,
    kind: EntityKind,
    vault: &mut Vault,
    out: &mut Vec<Entity>,
    claimed: &mut Vec<(usize, usize)>,
) {
    for caps in re.captures_iter(input) {
        let whole = caps.get(0).unwrap();
        if overlaps(claimed, whole.start(), whole.end()) {
            continue;
        }
        let Some(value) = caps.get(1) else { continue };
        claimed.push((whole.start(), whole.end()));
        let generalization = match kind {
            EntityKind::Address => Some("a city".into()),
            EntityKind::Location => Some("a city".into()),
            _ => None,
        };
        push_entity(vault, out, kind.clone(), value.as_str().trim(), value.start(), value.end(), generalization);
    }
}

fn push_entity(
    vault: &mut Vault,
    out: &mut Vec<Entity>,
    kind: EntityKind,
    value: &str,
    start: usize,
    end: usize,
    generalization: Option<String>,
) {
    let id = vault.intern(kind.clone(), value);
    // A repeated mention returns the same ref; don't list the same entity twice.
    if out.iter().any(|e| e.id == id) {
        return;
    }
    let sensitivity = kind.base_sensitivity();
    out.push(Entity {
        id,
        sensitivity,
        kind,
        relevance: Relevance::Helpful, // provisional; set from intent at the end
        confidence: 0.9,
        span: Span { start, end },
        generalization,
    });
}

fn extract_temporal(input: &str) -> Vec<Temporal> {
    RE_TEMPORAL
        .find_iter(input)
        .map(|m| Temporal {
            expression: m.as_str().trim().to_string(),
            resolved: None, // v1 leaves absolute resolution to a later temporal reasoner
            span: Span { start: m.start(), end: m.end() },
        })
        .collect()
}

fn overlaps(claimed: &[(usize, usize)], start: usize, end: usize) -> bool {
    claimed.iter().any(|&(s, e)| start < e && s < end)
}

// Relationships are not extracted in v1; exported so the type is exercised and the demo can
// construct them explicitly.
pub fn relate(from: &crate::context_ir::EntityRef, predicate: &str, to: &crate::context_ir::EntityRef) -> Relationship {
    Relationship { from: from.clone(), predicate: predicate.into(), to: to.clone() }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn phones(text: &str) -> Vec<String> {
        let mut vault = Vault::new();
        let ir = analyze(text, &mut vault);
        ir.entities
            .iter()
            .filter(|e| e.kind == EntityKind::Phone)
            .map(|e| vault.resolve(&e.id).unwrap().value.clone())
            .collect()
    }

    #[test]
    fn phone_numbers_are_found_as_people_write_them() {
        for (text, want) in [
            ("call 9876543210 now", "9876543210"),
            ("call +91 98765 43210 now", "+91 98765 43210"),
            ("call +919876543210 now", "+919876543210"),
            ("call 98765-43210 now", "98765-43210"),
            ("call 555-123-4567 now", "555-123-4567"),
            ("call (555) 123-4567 now", "(555) 123-4567"),
        ] {
            assert_eq!(phones(text), vec![want], "{text}");
        }
    }

    #[test]
    fn an_aadhaar_number_is_not_also_a_phone() {
        assert!(phones("My Aadhaar is 2345 6789 0123.").is_empty());
        assert!(phones("order 12345, room 42, year 2026").is_empty());
    }
}
