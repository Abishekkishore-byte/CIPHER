//! The re-hydration gate: the only door from refs back to real values.
//!
//! A model drives the harness by emitting tool calls, and the arguments it writes can name any
//! ref it has ever been shown. `write_file(path, "API_KEY = CREDENTIAL_01")` is a perfectly
//! reasonable thing for a model to say. Whether `CREDENTIAL_01` becomes the real key is not
//! the model's decision, and this module is where that is settled.
//!
//! Three checks, in order, all of them fail-closed:
//!
//! 1. **Is it actually a ref?** A ref-shaped token that the vault does not know is left alone.
//!    This matters more than it sounds: real code is full of `SHA_256`, `HTTP_11`, `UTF_16`,
//!    and a gate that treated every `[A-Z]+_\d\d` token as a protected value would refuse to
//!    write ordinary source. The vault, not the shape, decides what is a ref.
//! 2. **May this tool ever see this kind?** [`ToolSpec::may_resolve`] is a static declaration.
//!    A search tool that declares nothing can never be handed a credential, no matter what a
//!    model asks for or what capability happens to exist.
//! 3. **Is there a live capability?** Scoped to this ref, this tool, this operation, with uses
//!    left and time left.
//!
//! A refusal fails the **whole call**, never just the one argument. Substituting a placeholder
//! and running anyway is how a harness ends up writing `API_KEY = "CREDENTIAL_01"` into a file
//! that then fails in production — quietly wrong is worse than loudly refused.

use serde::Serialize;
use serde_json::Value;

use crate::audit::{Audit, Event};
use crate::capability::{CapabilityStore, Denial};
use crate::context_ir::{EntityKind, EntityRef};
use crate::policy::Target;
use crate::tool::{ToolCall, ToolSpec};
use crate::vault::Vault;

use crate::context_ir::REF_PATTERN as RE_REF;

/// Why a call was refused at the gate. Carries enough for the owner to understand and fix it.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct GateDenial {
    pub tool: String,
    pub reference: EntityRef,
    pub kind: EntityKind,
    pub reason: Reason,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", tag = "reason")]
pub enum Reason {
    /// The tool never declared that it handles values of this kind.
    NotDeclared,
    /// It declared the kind, but no live capability covers this ref for this tool.
    Capability(Denial),
}

impl std::fmt::Display for GateDenial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.reason {
            Reason::NotDeclared => write!(
                f,
                "{} is not permitted to handle {} values",
                self.tool,
                self.kind.tag()
            ),
            Reason::Capability(denial) => write!(f, "{denial} (for {})", self.tool),
        }
    }
}

/// Resolve every permitted ref in a call's arguments, or refuse the call.
///
/// On success the returned `Value` is structurally identical to the input with ref tokens
/// replaced by real values — ready to hand to [`crate::tool::Tool::call`].
pub fn resolve(
    call: &ToolCall,
    spec: &ToolSpec,
    vault: &Vault,
    capabilities: &mut CapabilityStore,
    audit: &mut Audit,
) -> Result<Value, GateDenial> {
    let target = Target::Tool(spec.name.clone());
    let mut denial = None;
    let resolved = walk(&call.arguments, &mut |text| {
        if denial.is_some() {
            return text.to_string();
        }
        substitute(text, spec, &target, vault, capabilities, audit, &mut denial)
    });
    // The denial is returned, not recorded: the caller reports it once, alongside every other
    // reason a call can be refused. Recording it here too counted each refusal twice.
    match denial {
        Some(d) => Err(d),
        None => Ok(resolved),
    }
}

/// Would [`resolve`] succeed? Same three checks, but nothing is spent and nothing is recorded.
///
/// Run before asking the owner to approve a call. Asking someone to approve an action the gate
/// is certain to refuse is not harmless noise — it teaches them to say yes without reading.
pub fn check(
    call: &ToolCall,
    spec: &ToolSpec,
    vault: &Vault,
    capabilities: &CapabilityStore,
) -> Result<(), GateDenial> {
    let target = Target::Tool(spec.name.clone());
    let mut first: Option<GateDenial> = None;
    walk(&call.arguments, &mut |text| {
        for m in RE_REF.find_iter(text) {
            if first.is_some() {
                break;
            }
            let reference = EntityRef(m.as_str().to_string());
            let Some(raw) = vault.resolve(&reference) else { continue };
            if !spec.may_resolve.iter().any(|k| k == &raw.kind) {
                first = Some(GateDenial {
                    tool: spec.name.clone(),
                    reference,
                    kind: raw.kind.clone(),
                    reason: Reason::NotDeclared,
                });
            } else if let Err(d) = capabilities.check(&reference, &target, &spec.operation) {
                first = Some(GateDenial {
                    tool: spec.name.clone(),
                    reference,
                    kind: raw.kind.clone(),
                    reason: Reason::Capability(d),
                });
            }
        }
        text.to_string()
    });
    match first {
        Some(d) => Err(d),
        None => Ok(()),
    }
}

/// Replace refs in one string, recording the first refusal rather than continuing past it.
fn substitute(
    text: &str,
    spec: &ToolSpec,
    target: &Target,
    vault: &Vault,
    capabilities: &mut CapabilityStore,
    audit: &mut Audit,
    denial: &mut Option<GateDenial>,
) -> String {
    RE_REF
        .replace_all(text, |caps: &regex::Captures| {
            let reference = EntityRef(caps[0].to_string());

            // 1. Shape is not authority. An unknown token is ordinary text — `SHA_256` stays
            //    `SHA_256`.
            let Some(raw) = vault.resolve(&reference) else {
                return caps[0].to_string();
            };

            if denial.is_some() {
                return caps[0].to_string();
            }

            // 2. Static least privilege.
            if !spec.may_resolve.iter().any(|k| k == &raw.kind) {
                *denial = Some(GateDenial {
                    tool: spec.name.clone(),
                    reference: reference.clone(),
                    kind: raw.kind.clone(),
                    reason: Reason::NotDeclared,
                });
                return caps[0].to_string();
            }

            // 3. A live, scoped grant.
            match capabilities.redeem(&reference, target, &spec.operation) {
                Ok(id) => {
                    audit.record(Event::CapabilityRedeemed {
                        id,
                        reference: reference.clone(),
                        operation: spec.operation.clone(),
                    });
                    audit.record(Event::Rehydrated {
                        reference,
                        target: crate::audit::target_name(target),
                    });
                    raw.value.clone()
                }
                Err(refused) => {
                    audit.record(Event::CapabilityRefused {
                        reference: reference.clone(),
                        target: crate::audit::target_name(target),
                        denial: refused.clone(),
                    });
                    *denial = Some(GateDenial {
                        tool: spec.name.clone(),
                        reference,
                        kind: raw.kind.clone(),
                        reason: Reason::Capability(refused),
                    });
                    caps[0].to_string()
                }
            }
        })
        .into_owned()
}

/// Apply `f` to every string anywhere in a JSON value, preserving structure. Refs can appear
/// in a nested object or an array element as readily as in a top-level string.
fn walk(value: &Value, f: &mut impl FnMut(&str) -> String) -> Value {
    match value {
        Value::String(s) => Value::String(f(s)),
        Value::Array(items) => Value::Array(items.iter().map(|v| walk(v, f)).collect()),
        Value::Object(map) => {
            Value::Object(map.iter().map(|(k, v)| (k.clone(), walk(v, f))).collect())
        }
        other => other.clone(),
    }
}

/// Mint the grants that make a later call possible.
///
/// Called when a value is about to be shown to a model as a ref: every tool that has declared
/// it handles this kind gets a scoped, expiring grant, so the model can legitimately pass the
/// ref onward to those tools and only those. Tools that declared nothing get nothing, which is
/// why most of the registry is unreachable for any given secret.
pub fn grant_to_capable_tools(
    reference: &EntityRef,
    kind: &EntityKind,
    specs: &[ToolSpec],
    purpose: &str,
    capabilities: &mut CapabilityStore,
    audit: &mut Audit,
) {
    for spec in specs.iter().filter(|s| s.may_resolve.iter().any(|k| k == kind)) {
        let id = capabilities.grant(
            reference.clone(),
            Target::Tool(spec.name.clone()),
            purpose,
            vec![spec.operation.clone()],
            // Enough uses for a tool to be retried after a recoverable failure, few enough
            // that a ref cannot be spent indefinitely across a long run.
            4,
            crate::capability::DEFAULT_TTL_SECS,
        );
        audit.record(Event::CapabilityIssued {
            id,
            reference: reference.clone(),
            target: format!("tool:{}", spec.name),
            purpose: purpose.into(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::Risk;
    use serde_json::json;

    fn writer_spec() -> ToolSpec {
        ToolSpec::reader("write_file", "Write a file.", json!({}))
            .risk(Risk::Medium)
            .operation("write")
            .may_resolve(&[EntityKind::Credential])
    }

    fn searcher_spec() -> ToolSpec {
        ToolSpec::reader("search_code", "Search.", json!({}))
    }

    /// A vault holding one credential, plus grants for whichever specs may handle it.
    fn fixture(specs: &[ToolSpec]) -> (Vault, CapabilityStore, Audit, EntityRef) {
        let mut vault = Vault::new();
        let reference = vault.intern(EntityKind::Credential, "sk-live-9f3a2b");
        let mut capabilities = CapabilityStore::new();
        let mut audit = Audit::new();
        grant_to_capable_tools(
            &reference,
            &EntityKind::Credential,
            specs,
            "restore the secret the model was never shown",
            &mut capabilities,
            &mut audit,
        );
        (vault, capabilities, audit, reference)
    }

    #[test]
    fn a_declared_tool_with_a_grant_gets_the_real_value_back() {
        let spec = writer_spec();
        let (vault, mut caps, mut audit, _) = fixture(&[spec.clone()]);
        let call = ToolCall::new(
            "write_file",
            json!({"path": "config.py", "content": "API_KEY = \"CREDENTIAL_01\"\n"}),
        );
        let resolved = resolve(&call, &spec, &vault, &mut caps, &mut audit).unwrap();
        assert_eq!(
            resolved["content"].as_str().unwrap(),
            "API_KEY = \"sk-live-9f3a2b\"\n"
        );
        assert_eq!(resolved["path"].as_str().unwrap(), "config.py");
    }

    #[test]
    fn a_tool_that_never_declared_the_kind_is_refused_even_with_the_ref_in_hand() {
        let writer = writer_spec();
        let searcher = searcher_spec();
        // Only the writer was granted anything; the searcher also never declared the kind.
        let (vault, mut caps, mut audit, _) = fixture(&[writer]);
        let call = ToolCall::new("search_code", json!({"pattern": "CREDENTIAL_01"}));
        let denial = resolve(&call, &searcher, &vault, &mut caps, &mut audit).unwrap_err();
        assert_eq!(denial.reason, Reason::NotDeclared);
    }

    #[test]
    fn a_declared_tool_without_a_grant_is_still_refused() {
        let spec = writer_spec();
        // No grants minted at all.
        let mut vault = Vault::new();
        vault.intern(EntityKind::Credential, "sk-live-9f3a2b");
        let mut caps = CapabilityStore::new();
        let mut audit = Audit::new();
        let call = ToolCall::new("write_file", json!({"content": "CREDENTIAL_01"}));
        let denial = resolve(&call, &spec, &vault, &mut caps, &mut audit).unwrap_err();
        assert_eq!(denial.reason, Reason::Capability(Denial::NoGrant));
    }

    #[test]
    fn ordinary_screaming_snake_identifiers_are_not_treated_as_refs() {
        let spec = writer_spec();
        let (vault, mut caps, mut audit, _) = fixture(&[spec.clone()]);
        let source = "const SHA_256: &str = \"x\";\nlet v = HTTP_11;\nenum E { UTF_16 }\n";
        let call = ToolCall::new("write_file", json!({"content": source}));
        let resolved = resolve(&call, &spec, &vault, &mut caps, &mut audit).unwrap();
        assert_eq!(
            resolved["content"].as_str().unwrap(),
            source,
            "identifiers the vault never minted must survive untouched"
        );
    }

    #[test]
    fn refs_are_resolved_wherever_they_are_nested() {
        let spec = writer_spec();
        let (vault, mut caps, mut audit, _) = fixture(&[spec.clone()]);
        let call = ToolCall::new(
            "write_file",
            json!({"edits": [{"replacement": "CREDENTIAL_01"}, {"replacement": "plain"}]}),
        );
        let resolved = resolve(&call, &spec, &vault, &mut caps, &mut audit).unwrap();
        assert_eq!(resolved["edits"][0]["replacement"], "sk-live-9f3a2b");
        assert_eq!(resolved["edits"][1]["replacement"], "plain");
    }

    #[test]
    fn one_refused_reference_fails_the_entire_call() {
        let spec = writer_spec();
        let (mut vault, mut caps, mut audit, _) = fixture(&[spec.clone()]);
        // A second secret exists but was never granted to anyone.
        vault.intern(EntityKind::Credential, "sk-other-000");
        let call = ToolCall::new(
            "write_file",
            json!({"content": "a = CREDENTIAL_01\nb = CREDENTIAL_02\n"}),
        );
        assert!(
            resolve(&call, &spec, &vault, &mut caps, &mut audit).is_err(),
            "a partially-resolvable call must be refused whole, not written with a placeholder"
        );
    }

    #[test]
    fn check_agrees_with_resolve_and_spends_nothing() {
        let spec = writer_spec();
        let (vault, mut caps, mut audit, reference) = fixture(&[spec.clone()]);
        let ok = ToolCall::new("write_file", json!({"content": "CREDENTIAL_01"}));
        let before = audit.len();
        assert!(check(&ok, &spec, &vault, &caps).is_ok());
        assert_eq!(audit.len(), before, "check must not record");
        assert_eq!(caps.peek(&reference, &Target::Tool("write_file".into())).unwrap().uses, 0);

        let searcher = searcher_spec();
        let refused = ToolCall::new("search_code", json!({"pattern": "CREDENTIAL_01"}));
        assert_eq!(check(&refused, &searcher, &vault, &caps).unwrap_err().reason, Reason::NotDeclared);
        assert!(resolve(&ok, &spec, &vault, &mut caps, &mut audit).is_ok());
    }

    #[test]
    fn a_refusal_is_returned_without_being_recorded_here() {
        let searcher = searcher_spec();
        let (vault, mut caps, mut audit, _) = fixture(&[writer_spec()]);
        let before = audit.len();
        let call = ToolCall::new("search_code", json!({"pattern": "CREDENTIAL_01"}));
        assert!(resolve(&call, &searcher, &vault, &mut caps, &mut audit).is_err());
        assert!(
            !audit.records()[before..].iter().any(|r| matches!(r.event, Event::ToolDenied { .. })),
            "the caller records the denial; recording it here too double-counts it"
        );
    }

    #[test]
    fn spending_a_grant_is_recorded_for_the_trace() {
        let spec = writer_spec();
        let (vault, mut caps, mut audit, reference) = fixture(&[spec.clone()]);
        let call = ToolCall::new("write_file", json!({"content": "CREDENTIAL_01"}));
        resolve(&call, &spec, &vault, &mut caps, &mut audit).unwrap();
        let trace = audit.trace(&reference);
        assert!(trace.iter().any(|r| matches!(r.event, Event::CapabilityIssued { .. })));
        assert!(trace.iter().any(|r| matches!(r.event, Event::Rehydrated { .. })));
    }
}
