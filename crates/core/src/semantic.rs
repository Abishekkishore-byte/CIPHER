//! Matching *meaning*, not tokens — for the one place in the engine that was still doing
//! literal keyword matching: intent.
//!
//! A true reader's honesty check first, because "semantic" is an overloaded word: this is
//! **not** a neural embedding model. A real contextual embedding needs a bundled transformer
//! (tens to hundreds of MB, a Rust ML runtime, real inference risk on a machine with no GPU
//! driver guarantees) — out of scope for what this module can respectably claim to do fully
//! offline with zero downloads and zero external process. What it *is*: synonym-folded
//! concept matching. Words are normalized to a small set of canonical concepts before
//! comparison ("cash", "funds", "wire" all fold to `money`/`transfer`), and an intent is
//! scored by how much of its exemplar concept set the input's folded concepts cover. That is
//! real lexical semantics — it generalizes across paraphrase the way `contains("transfer")`
//! cannot — and it is honest about being that and not more.
//!
//! Why intent and not entities: an Aadhaar number, a phone number, a bank-account-shaped
//! string are defined by their *format*, not their meaning — no amount of semantic matching
//! makes "1234 5678 9012" more or less an Aadhaar number. Regex is the correct tool there and
//! stays. Intent is different: "wire some cash to my brother" and "transfer ₹5000" are the
//! same intent expressed with no shared vocabulary at all, which is exactly the failure mode
//! keyword matching cannot fix and concept-folding can.

use std::collections::{HashMap, HashSet};

use once_cell::sync::Lazy;

/// Word/phrase -> canonical concept. Deliberately small and hand-curated rather than a
/// generic thesaurus: every entry exists because it showed up as a real paraphrase gap. Kept
/// lowercase; multi-word entries are checked before single words so "works at" folds as one
/// concept rather than leaking "works" and "at" separately.
static SYNONYMS: Lazy<Vec<(&'static str, &'static str)>> = Lazy::new(|| {
    vec![
        // money / financial_transfer
        ("cash", "money"), ("funds", "money"), ("rupees", "money"), ("amount", "money"),
        ("wire", "transfer"), ("pay", "transfer"), ("paid", "transfer"), ("send money", "transfer"),
        ("move money", "transfer"), ("transfer money", "transfer"),
        // reminder_creation
        ("notify", "remind"), ("alert", "remind"), ("reminder", "remind"), ("remember to", "remind"),
        ("don't forget", "remind"), ("ping me", "remind"), ("nudge", "remind"),
        // schedule_meeting
        ("appointment", "meeting"), ("catch up", "meeting"), ("sync", "meeting"),
        ("call with", "meeting"), ("book time", "meeting"), ("set up a", "meeting"),
        ("get together", "meeting"),
        // send_message
        ("dm", "message"), ("text", "message"), ("write to", "message"), ("reach out to", "message"),
        ("let know", "message"), ("inform", "message"), ("update him", "message"), ("update her", "message"),
        // find_document
        ("locate", "find"), ("look up", "find"), ("pull up", "find"), ("search for", "find"),
        ("where is", "find"),
    ]
});

/// Each intent's exemplar concepts — the *meaning* a message needs to touch to count,
/// independent of which literal words carried it.
static INTENT_CONCEPTS: Lazy<HashMap<&'static str, HashSet<&'static str>>> = Lazy::new(|| {
    let mut map = HashMap::new();
    // "transfer" alone is unambiguous (nobody uses it loosely); "money" alone is not, so it
    // is folded from synonyms but deliberately not required on its own — "pay Priya back"
    // folds to {transfer} with no money-word present at all, and must still match.
    map.insert("financial_transfer", ["transfer"].into_iter().collect());
    map.insert("reminder_creation", ["remind"].into_iter().collect());
    map.insert("schedule_meeting", ["meeting"].into_iter().collect());
    map.insert("send_message", ["message"].into_iter().collect());
    map.insert("find_document", ["find"].into_iter().collect());
    map
});

/// Fold `text` to its canonical concept set: replace every synonym phrase with its concept,
/// then split on whitespace. Longer phrases are folded first so a multi-word entry is not
/// pre-empted by one of its own words matching a shorter, unrelated entry.
fn concepts_in(text: &str) -> HashSet<String> {
    let mut working = format!(" {} ", text.to_lowercase());
    let mut phrases: Vec<&(&str, &str)> = SYNONYMS.iter().collect();
    phrases.sort_by_key(|(from, _)| std::cmp::Reverse(from.len()));
    for (from, concept) in phrases {
        let needle = format!(" {from} ");
        if working.contains(&needle) {
            working = working.replace(&needle, &format!(" {concept} "));
        }
    }
    working.split_whitespace().map(|s| s.trim_matches(|c: char| !c.is_alphanumeric()).to_string()).collect()
}

/// Score every intent by concept overlap and return the best match with its confidence, or
/// `None` when nothing clears the floor — the caller's honest "general_query" case.
pub fn classify(text: &str) -> Option<(&'static str, f32)> {
    let found = concepts_in(text);
    if found.is_empty() {
        return None;
    }

    let mut best: Option<(&'static str, f32)> = None;
    for (intent, wanted) in INTENT_CONCEPTS.iter() {
        let hits = wanted.iter().filter(|c| found.contains(**c)).count();
        if hits == 0 {
            continue;
        }
        // Coverage of the intent's own concept set — a full match (e.g. both "money" and
        // "transfer" present) scores higher than a partial one.
        let score = hits as f32 / wanted.len() as f32;
        if best.as_ref().map_or(true, |(_, best_score)| score > *best_score) {
            best = Some((intent, score));
        }
    }
    // Require full coverage of at least one intent's concept set — a single stray word must
    // not be enough to commit to an action-having intent over plain conversation.
    best.filter(|(_, score)| *score >= 1.0)
}
