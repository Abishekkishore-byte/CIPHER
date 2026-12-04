//! The output side of the boundary.
//!
//! Privacy is not only about what goes *into* a model. A tool can surface new sensitive data
//! (a filesystem search returns a path with the owner's name; a lookup returns an account),
//! and a reply built from refs has to become readable before the owner sees it. So the same
//! firewall runs on the way out, in two directions:
//!
//!   * **Re-hydrate** for the owner. The model reasons over `PERSON_01`; the owner should read
//!     "Ravi". Refs in an output bound for the trusted local screen are resolved from the
//!     vault. This is the mirror image of pseudonymization.
//!   * **Guard** for anywhere else. Output bound for an untrusted sink (a remote summarizer, a
//!     log, an external service) is re-analyzed as if it were fresh input, and any element the
//!     target's profile would not `Allow` is redacted in place — using the same engine and
//!     policy as the inbound path, so the two directions can never disagree.


use crate::audit::{Audit, Event};
use crate::context_ir::EntityRef;
use crate::engine;
use crate::policy::{Action, Profile, Target};
use crate::vault::Vault;

use crate::context_ir::REF_PATTERN as RE_REF;

/// Replace every ref in `text` with its real value from the vault, for display to the trusted
/// owner. An unknown ref (one not in this vault) is left untouched rather than guessed at.
pub fn rehydrate(text: &str, vault: &Vault) -> String {
    RE_REF
        .replace_all(text, |caps: &regex::Captures| {
            let reference = EntityRef(caps[0].to_string());
            vault
                .resolve(&reference)
                .map(|v| v.value.clone())
                .unwrap_or_else(|| caps[0].to_string())
        })
        .into_owned()
}

/// `rehydrate`, with the trail an exposure deserves: one record per distinct reference that
/// actually resolved, naming where the value went.
///
/// `rehydrate` itself stays pure because it runs in places where nothing has been handed to
/// anyone yet - the agent computes an owner-facing reply on every turn whether or not a caller
/// ever asks for it, and recording there would log exposures that never happened. Use this one
/// at the moment a value leaves: over a socket, onto a screen, into a file.
pub fn rehydrate_for(text: &str, vault: &Vault, audit: &mut Audit, target: &str) -> String {
    let mut seen: Vec<EntityRef> = Vec::new();
    let out = RE_REF
        .replace_all(text, |caps: &regex::Captures| {
            let reference = EntityRef(caps[0].to_string());
            match vault.resolve(&reference) {
                Some(entry) => {
                    if !seen.contains(&reference) {
                        seen.push(reference);
                    }
                    entry.value.clone()
                }
                None => caps[0].to_string(),
            }
        })
        .into_owned();
    for reference in seen {
        audit.record(Event::Rehydrated { reference, target: target.to_string() });
    }
    out
}

/// The result of guarding an outbound string: the sanitized text and how many elements were
/// removed, so a caller can refuse to send at all if too much had to be stripped.
#[derive(Clone, Debug, PartialEq)]
pub struct Guarded {
    pub text: String,
    pub redacted: usize,
}

/// Text that has had its secrets lifted into the vault, plus the refs that now stand in.
#[derive(Clone, Debug, PartialEq)]
pub struct Protected {
    pub text: String,
    /// Refs introduced or re-used, in order of appearance. The caller mints capabilities from
    /// these so a later tool call can legitimately put the values back.
    pub references: Vec<(EntityRef, crate::context_ir::EntityKind)>,
}

/// Lift every secret out of text that is *about to be shown to a model*, replacing it with a
/// ref. This is the inbound-from-tool direction of the boundary, and it is what makes reading
/// a file safe: `read_file` returns real source, but the key inside it is in the vault before
/// a single token reaches the model.
///
/// Two passes, and the second matters as much as the first:
///
/// 1. **Find new secrets** by shape and position ([`crate::secrets::scan`]).
/// 2. **Re-recognise values the vault already holds.** A key first seen in `config.py` will
///    turn up again in a stack trace, a grep hit, a `git diff`. Without this pass it would be
///    protected in one tool's output and in the clear in the next — and the model only has to
///    see it once.
pub fn protect(text: &str, vault: &mut Vault) -> Protected {
    protect_with(text, vault, &[])
}

/// [`protect`] with the owner's own secret patterns applied as well.
pub fn protect_with(
    text: &str,
    vault: &mut Vault,
    custom: &[crate::secrets::Custom],
) -> Protected {
    use crate::context_ir::EntityKind;

    // (start, end, kind, value) for every span to replace, collected before any mutation.
    let mut spans: Vec<(usize, usize, EntityKind, String)> = crate::secrets::scan_with(text, custom)
        .into_iter()
        // A reference is not a secret. Text that already went through protection — a task one
        // agent wrote for another, an owner quoting what they were shown — says
        // `API_KEY = "CREDENTIAL_01"`, which is exactly the shape the detector looks for.
        // Vaulting it would mint CREDENTIAL_02 whose "value" is the string CREDENTIAL_01: a
        // ref for a ref, a broken write-back, and a false leak alarm wherever the example
        // appears. The vault, not the shape, decides what a ref is — here as in the gate.
        .filter(|f| !is_known_ref(&f.value, vault))
        .map(|f| (f.start, f.end, f.kind, f.value))
        .collect();

    // Pass 2: literal occurrences of values already interned. Longest first so a value that
    // contains another does not get half-replaced.
    let mut known: Vec<(EntityKind, String)> = vault.known_values();
    known.sort_by_key(|(_, v)| std::cmp::Reverse(v.len()));
    for (kind, value) in known {
        if value.len() < 6 {
            continue; // too short to match meaningfully; would fire on ordinary words
        }
        // The clear form, and its disguises: split by invisible characters or full-width
        // (mapped back to the original span), re-spelt (JSON, percent, hex), or base64-encoded
        // alone or inside a larger blob — the whole run is replaced (see crate::encodings).
        let mut found = crate::encodings::find_disguised(text, &value);
        for spelling in crate::encodings::spellings(&value) {
            let mut from = 0;
            while let Some(at) = text[from..].find(spelling.as_str()) {
                found.push((from + at, from + at + spelling.len()));
                from += at + spelling.len();
            }
        }
        found.extend(crate::encodings::base64_runs_containing(text, &value));
        found.extend(crate::encodings::percent_runs_containing(text, &value));
        for (start, end) in found {
            if !spans.iter().any(|(s, e, _, _)| start < *e && *s < end) {
                // Each disguised copy is vaulted as exactly the text it was, so writing its
                // reference back restores the same bytes: a base64 secret in a manifest stays
                // base64. A plain occurrence is the value itself and keeps its reference.
                spans.push((start, end, kind.clone(), text[start..end].to_string()));
            }
        }
    }

    spans.sort_by_key(|(start, _, _, _)| *start);
    let mut references = Vec::new();
    for (_, _, kind, value) in &spans {
        let reference = vault.intern(kind.clone(), value);
        if !references.iter().any(|(r, _): &(EntityRef, EntityKind)| r == &reference) {
            references.push((reference, kind.clone()));
        }
    }

    // Replace from the back so earlier offsets stay valid.
    let mut out = text.to_string();
    for (start, end, kind, value) in spans.into_iter().rev() {
        let reference = vault.intern(kind, &value);
        out.replace_range(start..end, &reference.0);
    }

    Protected { text: out, references }
}

/// Whether `value` is, in its entirety, a ref this vault minted.
fn is_known_ref(value: &str, vault: &Vault) -> bool {
    RE_REF
        .find(value)
        .is_some_and(|m| m.start() == 0 && m.end() == value.len())
        && vault.resolve(&EntityRef(value.to_string())).is_some()
}

/// Re-analyze an output bound for `target` and redact anything the target may not `Allow`.
/// Trusted sinks (the owner, the local model) are re-hydrated instead of redacted.
pub fn guard(text: &str, target: Target, vault: &mut Vault) -> Guarded {
    if matches!(target, Target::User | Target::LocalModel) {
        return Guarded { text: rehydrate(text, vault), redacted: 0 };
    }

    let ir = engine::analyze(text, vault);
    let profile = Profile::for_target(target);

    // Collect the byte spans of every element this target may not see in full. Redact from the
    // back so earlier offsets stay valid as the string shrinks.
    let mut spans: Vec<(usize, usize)> = ir
        .entities
        .iter()
        .filter(|e| profile.action_for(&e.kind, e.sensitivity) != Action::Allow)
        .map(|e| (e.span.start, e.span.end))
        .collect();
    spans.sort_by(|a, b| b.0.cmp(&a.0));

    let redacted = spans.len();
    let mut out = text.to_string();
    for (start, end) in spans {
        out.replace_range(start..end, "[REDACTED]");
    }
    Guarded { text: out, redacted }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context_ir::EntityKind;

    #[test]
    fn a_key_in_a_file_becomes_a_reference_before_a_model_sees_it() {
        let mut vault = Vault::new();
        let source = "API_KEY = \"sk-live-4f8a2bd91c7e5506\"\nTIMEOUT = 30\n";
        let protected = protect(source, &mut vault);
        assert_eq!(protected.text, "API_KEY = \"CREDENTIAL_01\"\nTIMEOUT = 30\n");
        assert_eq!(protected.references.len(), 1);
        // And it round-trips: the owner, or a granted tool, gets the real thing back.
        assert_eq!(rehydrate(&protected.text, &vault), source);
    }

    #[test]
    fn handing_a_value_out_records_it_once_per_reference() {
        let mut vault = Vault::new();
        let protected = protect(
            "API_KEY = \"sk-live-4f8a2bd91c7e5506\"
AGAIN = \"sk-live-4f8a2bd91c7e5506\"
",
            &mut vault,
        );
        let mut audit = Audit::new();
        let out = rehydrate_for(&protected.text, &vault, &mut audit, "the owner");
        assert!(out.contains("sk-live-4f8a2bd91c7e5506"));
        // The same value stands behind both mentions, so it is one exposure, not two.
        assert_eq!(audit.summary().rehydrations, 1, "{:?}", audit.records());
        assert!(audit.records().iter().any(
            |r| matches!(&r.event, Event::Rehydrated { target, .. } if target == "the owner")
        ));
    }

    #[test]
    fn a_reference_nobody_holds_is_left_alone_and_not_recorded() {
        let vault = Vault::new();
        let mut audit = Audit::new();
        let out = rehydrate_for("see CREDENTIAL_07", &vault, &mut audit, "the owner");
        assert_eq!(out, "see CREDENTIAL_07");
        assert_eq!(audit.summary().rehydrations, 0);
    }

    #[test]
    fn a_value_already_in_the_vault_is_caught_again_in_other_output() {
        let mut vault = Vault::new();
        protect("API_KEY = \"sk-live-4f8a2bd91c7e5506\"", &mut vault);
        // Now the same key shows up in a stack trace, with nothing secret-looking around it.
        let trace = "  at auth.rs:41: request failed with sk-live-4f8a2bd91c7e5506";
        let protected = protect(trace, &mut vault);
        assert!(
            !protected.text.contains("sk-live"),
            "a known value must not leak through a second tool: {}",
            protected.text
        );
        assert!(protected.text.contains("CREDENTIAL_01"));
    }

    #[test]
    fn the_same_secret_seen_twice_keeps_one_reference() {
        let mut vault = Vault::new();
        let protected = protect(
            "a = \"sk-live-4f8a2bd91c7e5506\"\nb = \"sk-live-4f8a2bd91c7e5506\"\n",
            &mut vault,
        );
        assert_eq!(protected.references.len(), 1);
        assert_eq!(protected.text.matches("CREDENTIAL_01").count(), 2);
    }

    #[test]
    fn text_with_nothing_sensitive_is_returned_unchanged() {
        let mut vault = Vault::new();
        let source = "fn main() { println!(\"hello\"); }";
        let protected = protect(source, &mut vault);
        assert_eq!(protected.text, source);
        assert!(protected.references.is_empty());
        assert!(vault.is_empty());
    }

    #[test]
    fn a_custom_kind_with_an_underscore_round_trips() {
        let mut vault = Vault::new();
        let custom = [crate::secrets::Custom::new(
            "employee id",
            EntityKind::Other("employee_id".into()),
            r"\bEMP-(\d{6})\b",
        )
        .unwrap()];
        let source = "assigned to EMP-204519";
        let protected = protect_with(source, &mut vault, &custom);
        assert_eq!(protected.text, "assigned to EMP-EMPLOYEE_ID_01");
        assert_eq!(rehydrate(&protected.text, &vault), source);
    }

    #[test]
    fn a_reference_in_secret_shaped_text_is_not_vaulted_as_a_new_secret() {
        let mut vault = Vault::new();
        protect("API_KEY = \"sk-live-4f8a2bd91c7e5506\"", &mut vault);
        let text = "keep API_KEY = \"CREDENTIAL_01\" and DATABASE_URL=postgres://u:CREDENTIAL_01@db/x";
        let protected = protect(text, &mut vault);
        assert_eq!(protected.text, text, "a ref was treated as a secret");
        assert!(protected.references.is_empty());
        assert_eq!(vault.len(), 1, "a ref for a ref was minted");
    }

    #[test]
    fn a_ref_shaped_value_the_vault_never_minted_is_still_protected() {
        // Shape is not authority in either direction: an unknown `X_2024`-style value in a
        // secret position is treated as the secret it may be.
        let mut vault = Vault::new();
        let protected = protect("SECRET_KEY = \"ROTATION_2024\"", &mut vault);
        assert_eq!(vault.len(), 1, "{}", protected.text);
    }

    #[test]
    fn rehydration_leaves_a_reference_it_does_not_know() {
        let vault = Vault::new();
        assert_eq!(rehydrate("see CREDENTIAL_07", &vault), "see CREDENTIAL_07");
    }

    #[test]
    fn guarding_for_an_untrusted_sink_removes_what_it_may_not_see() {
        let mut vault = Vault::new();
        let guarded = guard("call Ravi on 9876543210", Target::RemoteModel, &mut vault);
        assert!(!guarded.text.contains("9876543210"));
        assert!(guarded.redacted > 0);
    }

    #[test]
    fn known_values_round_trip_through_the_vault() {
        let mut vault = Vault::new();
        vault.intern(EntityKind::Credential, "sk-live-abcdef123456");
        let known = vault.known_values();
        assert_eq!(known, vec![(EntityKind::Credential, "sk-live-abcdef123456".to_string())]);
    }
}
