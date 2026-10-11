//! The privacy playground: one sentence through the context engine and the firewall, and what
//! every target would be handed for it.
//!
//! One implementation, used twice: by the console (`POST /inspect`) and, compiled to
//! WebAssembly, by the public demo page — where it runs in the visitor's own tab and nothing is
//! sent anywhere. Nothing is recorded and nothing persists: the vault is created for the call
//! and dropped with it.

use serde_json::{json, Value};

use crate::necessity::{self, Stage};
use crate::policy::{Profile, Target};
use crate::rights::Purpose;
use crate::vault::Vault;

/// The longest text the playground will analyse. It is a microscope, not a pipeline.
pub const MAX: usize = 4000;

/// Why a sentence could not be analysed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refused {
    Empty,
    TooLong,
    /// An unknown stage or an invalid purpose name, with the reason.
    Invalid(String),
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refused::Empty => f.write_str("a non-empty \"text\" is required"),
            Refused::TooLong => write!(f, "the playground takes at most {MAX} bytes"),
            Refused::Invalid(reason) => f.write_str(reason),
        }
    }
}

/// Analyse `text` for `purpose` (or the one its intent implies) at `stage` (`plan`, `verify`
/// or `execute`). The result names each entity found, with its value — the caller's own
/// sentence, shown back to the caller — and, per target, exactly what that target is handed.
pub fn inspect(text: &str, purpose: Option<&str>, stage: &str) -> Result<Value, Refused> {
    if text.trim().is_empty() {
        return Err(Refused::Empty);
    }
    if text.len() > MAX {
        return Err(Refused::TooLong);
    }
    let stage_of = match stage {
        "plan" => Stage::Plan,
        "verify" => Stage::Verify,
        "execute" => Stage::Execute,
        other => return Err(Refused::Invalid(format!("unknown stage '{other}' (plan, verify, execute)"))),
    };
    let mut vault = Vault::new();
    let mut ir = crate::engine::analyze(text, &mut vault);
    let purpose = match purpose.filter(|p| !p.is_empty()) {
        Some(p) => Some(Purpose::new(p).map_err(Refused::Invalid)?),
        None => Purpose::for_intent(&ir.intent.name),
    };
    if let Some(p) = &purpose {
        necessity::apply(&mut ir, p, stage_of);
    }
    let entities: Vec<Value> = ir
        .entities
        .iter()
        .map(|e| {
            json!({
                "ref": e.id,
                "kind": e.kind.tag(),
                "sensitivity": e.sensitivity,
                "relevance": e.relevance,
                "confidence": e.confidence,
                "value": vault.resolve(&e.id).map(|v| v.value.clone()),
            })
        })
        .collect();
    let targets = [
        ("remote model", Target::RemoteModel),
        ("local model", Target::LocalModel),
        ("payments tool", Target::Tool("payments".into())),
        ("messaging tool", Target::Tool("messaging".into())),
        ("calendar tool", Target::Tool("calendar".into())),
    ];
    let exposures: Vec<Value> = targets
        .iter()
        .map(|(name, target)| {
            let exposed = crate::firewall::expose(&ir, &Profile::for_target(target.clone()), &vault);
            json!({"target": name, "exposed": exposed})
        })
        .collect();
    Ok(json!({
        "intent": ir.intent,
        "purpose": purpose,
        "stage": stage,
        "entities": entities,
        "relationships": ir.relationships,
        "exposures": exposures,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target<'a>(r: &'a Value, name: &str) -> &'a Value {
        &r["exposures"].as_array().unwrap().iter().find(|e| e["target"] == name).unwrap()["exposed"]
    }

    #[test]
    fn a_payment_goes_to_the_payments_tool_and_not_to_a_remote_model() {
        let r = inspect("Send ₹25,000 to Ravi's account ending 8832.", None, "execute").unwrap();
        assert_eq!(r["purpose"], "payment");
        assert_eq!(target(&r, "remote model")["permitted"], false);
        assert!(!target(&r, "remote model").to_string().contains("8832"));
        assert!(target(&r, "payments tool").to_string().contains("8832"));
    }

    #[test]
    fn bad_input_is_refused_with_a_reason() {
        assert_eq!(inspect("  ", None, "execute"), Err(Refused::Empty));
        assert_eq!(inspect(&"x".repeat(MAX + 1), None, "execute"), Err(Refused::TooLong));
        assert!(matches!(inspect("hi", None, "later"), Err(Refused::Invalid(_))));
        assert!(matches!(inspect("hi", Some("Not A Purpose"), "plan"), Err(Refused::Invalid(_))));
    }
}
