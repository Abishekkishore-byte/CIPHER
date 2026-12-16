//! The audit trail.
//!
//! Every privacy-relevant decision emits an event: what was classified, what was granted, what
//! was resolved, what was refused. The log is what turns "CIPHER protected this" from a claim
//! into something a person can check.
//!
//! **The log cannot hold a raw value.** Not by convention — by type. An [`Event`] has no field
//! that accepts free user text: it carries refs, kinds, counts, target names and decisions.
//! There is deliberately no `Event::Note(String)` escape hatch, because that is the field a
//! future caller would eventually pass a secret to. Where an event needs to describe something
//! textual, it stores the *shape* of it (a length, a kind, a ref), never the thing itself.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::capability::{CapabilityId, Denial};
use crate::context_ir::{EntityKind, EntityRef, Sensitivity};
use crate::intent_lock::IntentViolation;
use crate::policy::{Action, Target};
use crate::rights::{PassportId, Purpose, Right, RightsDenial};

/// A stable, machine-readable name for each event, matching the observability list in the
/// spec so a consumer can filter without parsing prose.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "event")]
pub enum Event {
    /// The context engine classified an element. No value, only what it is.
    ContextDetected {
        reference: EntityRef,
        kind: EntityKind,
        sensitivity: Sensitivity,
    },
    /// A raw value left the input and entered the vault.
    VaultStored { reference: EntityRef, kind: EntityKind },
    /// The firewall decided what a target may see for one element.
    Classified {
        reference: EntityRef,
        target: String,
        action: Action,
    },
    /// An element was dropped because the task did not need it, regardless of sensitivity.
    Minimized { reference: EntityRef },
    /// A whole exposure was refused because a required element could not be shown.
    ExposureDenied { target: String, reason: String },
    CapabilityIssued {
        id: CapabilityId,
        reference: EntityRef,
        target: String,
        purpose: String,
    },
    CapabilityRedeemed { id: CapabilityId, reference: EntityRef, operation: String },
    CapabilityRefused { reference: EntityRef, target: String, denial: Denial },
    /// A request went to a model. `exposed` counts elements the model could see at all;
    /// `raw_exposed` counts those it saw in the clear — the number that must stay 0 for a
    /// remote target.
    ModelRequest { target: String, exposed: usize, raw_exposed: usize },
    ModelResponse { target: String, tool_calls: usize },
    ToolRequest { tool: String, operation: String, risk: Risk },
    ToolDenied { tool: String, reason: String },
    ToolCompleted { tool: String, ok: bool },
    /// A value was re-hydrated for execution — the moment a ref became real again.
    Rehydrated { reference: EntityRef, target: String },
    /// The output firewall removed something on the way out.
    OutputRedacted { target: String, count: usize },
    /// Untrusted content tried to issue instructions.
    InjectionBlocked { source: String, signals: usize },
    /// The owner attached something to a message. For an image, `target` is where it went as
    /// it is: no secret detection reads pictures. A text file was protected like any file read.
    Attached { name: String, kind: String, bytes: usize, target: String },
    /// A value was erased: its vault entry removed and its rights revoked for good. What it
    /// was is not recorded, only that the owner had it forgotten.
    Erased { reference: EntityRef },
    /// An outbound action needed a person's explicit answer because of where its data or its
    /// destination came from (see [`crate::flow`]).
    FlowGuarded { tool: String, reason: String },
    /// The owner was asked to approve something.
    ConfirmationRequested { tool: String, risk: Risk },
    ConfirmationResolved { tool: String, allowed: bool },
    AgentStep { index: usize, tool: Option<String> },
    /// The planner handed task number `task` to an agent in `role`. The task text is not
    /// recorded — it is model-written and could carry anything.
    Delegated { role: String, task: usize },
    /// That agent finished (or was stopped) after `steps` tool calls.
    Returned { role: String, steps: usize, reason: StopReason },
    AgentCompleted { steps: usize, reason: StopReason },
    /// The owner's intent was sealed. Every later decision in the trail was held to the lock
    /// with this fingerprint.
    IntentLocked { purpose: Purpose, fingerprint: String },
    /// A proposed action did not match the sealed intent.
    IntentRefused { tool: String, violation: IntentViolation },
    PassportIssued { reference: EntityRef, id: PassportId },
    /// A right over a value was exercised: today, always `Act`, at re-hydration.
    RightsExercised { reference: EntityRef, right: Right, target: String },
    RightsRefused { reference: EntityRef, target: String, denial: RightsDenial },
    /// Every passport over a value was revoked; `revoked` counts the ones that were live.
    PassportRevoked { reference: EntityRef, revoked: usize },
}

/// How much damage an action could do if it were the wrong one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Risk {
    Safe,
    Low,
    Medium,
    High,
    Destructive,
}

impl fmt::Display for Risk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Risk::Safe => "SAFE",
            Risk::Low => "LOW",
            Risk::Medium => "MEDIUM",
            Risk::High => "HIGH",
            Risk::Destructive => "DESTRUCTIVE",
        })
    }
}

/// Why an agent run ended. Anything other than `Done` means a budget caught it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StopReason {
    Done,
    StepBudget,
    ToolBudget,
    FailureBudget,
    RepeatGuard,
    Cancelled,
    ModelError,
}

impl fmt::Display for StopReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            StopReason::Done => "finished",
            StopReason::StepBudget => "hit the step budget",
            StopReason::ToolBudget => "hit the tool-call budget",
            StopReason::FailureBudget => "too many failing steps",
            StopReason::RepeatGuard => "started repeating itself",
            StopReason::Cancelled => "cancelled",
            StopReason::ModelError => "the model could not be reached",
        })
    }
}

/// An event plus when it happened.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Record {
    /// Seconds since the Unix epoch.
    pub at: u64,
    pub event: Event,
}

/// An in-memory, append-only trail for one session.
#[derive(Default)]
pub struct Audit {
    records: Vec<Record>,
    enabled: bool,
}

impl Audit {
    /// Audit on by default: a harness whose logging is opt-in logs nothing in the runs that
    /// matter, which are the ones nobody planned for.
    pub fn new() -> Self {
        Self { records: Vec::new(), enabled: true }
    }

    pub fn disabled() -> Self {
        Self { records: Vec::new(), enabled: false }
    }

    /// Continue a trail saved by an earlier run of the same session, so a resumed session's
    /// saved trail is the whole history rather than only what happened since the resume.
    pub fn restore(records: Vec<Record>) -> Self {
        Self { records, enabled: true }
    }

    pub fn record(&mut self, event: Event) {
        if self.enabled {
            self.records.push(Record { at: crate::capability::now(), event });
        }
    }

    pub fn records(&self) -> &[Record] {
        &self.records
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Every event concerning one ref, oldest first — the "privacy trace" the spec asks for:
    /// where a value came from, how it was classified, where it went, when it was resolved.
    pub fn trace(&self, reference: &EntityRef) -> Vec<&Record> {
        self.records.iter().filter(|r| r.event.reference() == Some(reference)).collect()
    }

    /// Counters for the dashboard. Deliberately counts rather than a synthesized "score" —
    /// a number nobody can define is worse than no number.
    pub fn summary(&self) -> Summary {
        let mut s = Summary::default();
        // Distinct values, not events: a key re-recognised by a second read (or a second
        // agent) is still one protected value, and the counter is labelled as values.
        let mut stored = std::collections::HashSet::new();
        for record in &self.records {
            match &record.event {
                Event::VaultStored { reference, .. } => {
                    if stored.insert(reference.0.clone()) {
                        s.protected += 1;
                    }
                }
                Event::Minimized { .. } => s.minimized += 1,
                Event::CapabilityIssued { .. } => s.capabilities_issued += 1,
                Event::CapabilityRefused { .. } => s.refusals += 1,
                Event::ExposureDenied { .. } | Event::ToolDenied { .. } => s.blocked += 1,
                Event::Rehydrated { .. } => s.rehydrations += 1,
                Event::OutputRedacted { count, .. } => s.output_redactions += count,
                Event::InjectionBlocked { .. } => s.injections_blocked += 1,
                Event::ModelRequest { raw_exposed, .. } => s.raw_values_exposed += raw_exposed,
                _ => {}
            }
        }
        s
    }

    /// The whole trail as JSON Lines, for `cipher audit` and for shipping to a log sink.
    pub fn to_jsonl(&self) -> String {
        self.records
            .iter()
            .filter_map(|r| serde_json::to_string(r).ok())
            .collect::<Vec<_>>()
            .join("\n")
    }
}

impl Event {
    /// The ref this event is about, when it is about one. Drives [`Audit::trace`].
    pub fn reference(&self) -> Option<&EntityRef> {
        match self {
            Event::ContextDetected { reference, .. }
            | Event::VaultStored { reference, .. }
            | Event::Classified { reference, .. }
            | Event::Minimized { reference }
            | Event::CapabilityIssued { reference, .. }
            | Event::CapabilityRedeemed { reference, .. }
            | Event::CapabilityRefused { reference, .. }
            | Event::Rehydrated { reference, .. }
            | Event::PassportIssued { reference, .. }
            | Event::RightsExercised { reference, .. }
            | Event::RightsRefused { reference, .. }
            | Event::PassportRevoked { reference, .. } => Some(reference),
            Event::IntentRefused {
                violation: IntentViolation::UnboundReference { reference, .. },
                ..
            } => Some(reference),
            _ => None,
        }
    }
}

/// Plain counts, no derived score.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Summary {
    pub protected: usize,
    pub minimized: usize,
    pub capabilities_issued: usize,
    pub refusals: usize,
    pub blocked: usize,
    pub rehydrations: usize,
    pub output_redactions: usize,
    pub injections_blocked: usize,
    /// Raw sensitive values that reached a model in the clear. For any remote target this is
    /// the headline number and it must be 0.
    pub raw_values_exposed: usize,
}

/// A stable display name for a target, for events and messages.
pub fn target_name(target: &Target) -> String {
    match target {
        Target::User => "owner".into(),
        Target::LocalModel => "local model".into(),
        Target::RemoteModel => "remote model".into(),
        Target::Tool(name) => format!("tool:{name}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_trace_follows_one_reference_through_its_whole_life() {
        let mut audit = Audit::new();
        let account = EntityRef("ACCOUNT_01".into());
        let person = EntityRef("PERSON_01".into());
        audit.record(Event::ContextDetected {
            reference: account.clone(),
            kind: EntityKind::BankAccount,
            sensitivity: Sensitivity::Critical,
        });
        audit.record(Event::VaultStored {
            reference: person.clone(),
            kind: EntityKind::Person,
        });
        audit.record(Event::Rehydrated {
            reference: account.clone(),
            target: "tool:payments".into(),
        });

        let trace = audit.trace(&account);
        assert_eq!(trace.len(), 2, "only the account's own events");
        assert_eq!(audit.trace(&person).len(), 1);
    }

    #[test]
    fn the_summary_counts_a_clean_remote_exposure_as_zero_raw_values() {
        let mut audit = Audit::new();
        audit.record(Event::ModelRequest {
            target: "remote model".into(),
            exposed: 4,
            raw_exposed: 0,
        });
        audit.record(Event::OutputRedacted { target: "remote model".into(), count: 2 });
        let s = audit.summary();
        assert_eq!(s.raw_values_exposed, 0);
        assert_eq!(s.output_redactions, 2);
    }

    #[test]
    fn a_value_protected_twice_is_counted_once() {
        let mut audit = Audit::new();
        for _ in 0..3 {
            audit.record(Event::VaultStored {
                reference: EntityRef("CREDENTIAL_01".into()),
                kind: EntityKind::Credential,
            });
        }
        audit.record(Event::VaultStored { reference: EntityRef("PERSON_01".into()), kind: EntityKind::Person });
        assert_eq!(audit.summary().protected, 2);
    }

    #[test]
    fn a_disabled_audit_records_nothing() {
        let mut audit = Audit::disabled();
        audit.record(Event::Minimized { reference: EntityRef("PHONE_01".into()) });
        assert!(audit.is_empty());
    }
}
