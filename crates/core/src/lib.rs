//! # cipher-core
//!
//! The Context-First Privacy core. Its one job is the inversion that defines the harness:
//!
//! ```text
//! raw input ─▶ Context Engine ─▶ Context IR ─▶ Privacy Firewall ─▶ exposed context ─▶ tokenize ─▶ model
//!                    │                                  │
//!                    └── secrets ──▶ Vault ◀────────────┘  (resolved only by trusted local tools, at action time)
//! ```
//!
//! Tokenization is downstream of everything here. By the time a token sequence is built, the
//! raw personal data has already been separated into the vault and the firewall has decided,
//! for this specific target, exactly which elements may be re-exposed and in what form.
//!
//! The same firewall governs every boundary — model, tool input, tool output, memory — by
//! being applied with a different [`policy::Target`]. This module ships the model/tool
//! direction; output and memory reuse [`firewall::expose`] with their own profiles.

pub mod agent;
pub mod audit;
pub mod bench;
pub mod capability;
pub mod checkpoint;
pub mod context_ir;
pub mod crew;
pub mod encodings;
pub mod engine;
pub mod firewall;
pub mod flow;
pub mod identifiers;
pub mod gate;
pub mod intent_lock;
pub mod memory;
pub mod necessity;
pub mod model;
pub mod output;
pub mod playground;
pub mod policy;
pub mod receipt;
pub mod render;
pub mod rights;
pub mod secrets;
pub mod semantic;
pub mod studio;
pub mod tool;
pub mod trust;
pub mod vault;

pub use agent::{
    run, Approver, AutoApprove, Budget, Decision, DenyAll, Outcome, Scripted, Session, Step,
};
pub use gate::{grant_to_capable_tools, GateDenial};
pub use tool::{Registry, Tool, ToolCall, ToolCx, ToolResult, ToolSpec};
pub use audit::{Audit, Event, Risk, StopReason, Summary};
pub use capability::{Capability, CapabilityId, CapabilityStore, Denial};
pub use context_ir::{ContextIR, Entity, EntityKind, EntityRef, Relevance, Sensitivity};
pub use firewall::{expose, ExposedContext, ExposedEntity};
pub use intent_lock::{IntentLock, IntentLockBuilder, IntentSpec, IntentViolation, Pin};
pub use necessity::Stage;
pub use receipt::Receipt;
pub use rights::{
    Escalation, IssueRefused, Passport, PassportId, PassportPolicy, PassportRule, PassportSpec,
    PassportStatus, PassportStore, Purpose, Right, RightsDenial,
};
pub use memory::{evaluate as evaluate_memory, MemoryDecision, MemoryFact};
pub use model::{Message, ModelError, ModelProvider, ModelRequest, ModelResponse};
pub use output::{guard, protect, protect_with, rehydrate, Guarded, Protected};
pub use policy::{Action, Profile, Target};
pub use trust::{Provenance, Signal, SignalKind};
pub use vault::{RawValue, Vault};

/// Govern one input for one target in a single call: analyze into a [`ContextIR`], then expose
/// it through the [`policy::Profile`] for that target. The `vault` accumulates the raw values
/// across calls so refs stay stable within a session.
pub fn govern(input: &str, target: Target, vault: &mut Vault) -> (ContextIR, ExposedContext) {
    let ir = engine::analyze(input, vault);
    let profile = Profile::for_target(target);
    let exposed = firewall::expose(&ir, &profile, vault);
    (ir, exposed)
}

/// [`govern`], with the Necessity Engine applied first: `purpose` at `stage` re-assesses what
/// each element is for, prohibiting what the purpose forbids and making necessity depend on
/// where the workflow is (an account is not exposed while a beneficiary is being verified).
pub fn govern_for(
    input: &str,
    target: Target,
    purpose: &Purpose,
    stage: Stage,
    vault: &mut Vault,
) -> (ContextIR, ExposedContext) {
    let mut ir = engine::analyze(input, vault);
    necessity::apply(&mut ir, purpose, stage);
    let profile = Profile::for_target(target);
    let exposed = firewall::expose(&ir, &profile, vault);
    (ir, exposed)
}

/// The privileged side of the boundary: a trusted, local tool resolving the refs it was
/// permitted back to their real values, from the vault, at the moment of action. This is the
/// counterpart to pseudonymization — the reason the system is functional and not merely
/// silent. A tool only ever sees `Action::Allow` elements as real values in its exposed
/// context; this simply reads them back out for execution.
pub fn resolve_for_execution<'a>(
    exposed: &'a ExposedContext,
    vault: &'a Vault,
) -> Vec<(EntityKind, String)> {
    exposed
        .entities
        .iter()
        .filter(|e| e.action == Action::Allow)
        .filter_map(|e| vault.resolve(&e.reference).map(|v| (e.kind.clone(), v.value.clone())))
        .collect()
}
