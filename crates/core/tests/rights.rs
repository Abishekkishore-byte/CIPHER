//! CIPHER-H, end to end through the real agent loop: the blueprint's §34 lifecycle for
//! "Send ₹25,000 to Ravi's account", with a scripted model that tries every way §15 says it
//! must not — export the account, raise the amount, pay twice — and one call that is exactly
//! what the owner asked for.

use cipher_core::agent::{self, AutoApprove, Budget, Scripted, Session};
use cipher_core::audit::{Event, StopReason};
use cipher_core::context_ir::{
    ContextIR, Entity, EntityKind, EntityRef, Intent, Relevance, Span,
};
use cipher_core::model::ModelResponse;
use cipher_core::policy::{Profile, Target};
use cipher_core::tool::{Registry, Tool, ToolCall, ToolCx, ToolResult, ToolSpec};
use cipher_core::trust::Provenance;
use cipher_core::{
    firewall, govern_for, grant_to_capable_tools, receipt, IntentLock, IntentViolation,
    PassportSpec, Purpose, Right, RightsDenial, Stage, Vault,
};
use serde_json::{json, Value};

const ACCOUNT: &str = "1234567898832";
const AMOUNT: &str = "₹25,000";

/// A banking tool that records exactly what reached it after the gate.
#[derive(Clone)]
struct Bank {
    spec: ToolSpec,
    seen: std::sync::Arc<std::sync::Mutex<Vec<Value>>>,
}

impl Bank {
    fn new(name: &str) -> Self {
        Self {
            spec: ToolSpec::reader(name, "Banking.", json!({}))
                .operation(name)
                .may_resolve(&[EntityKind::BankAccount, EntityKind::Amount]),
            seen: Default::default(),
        }
    }
    fn seen(&self) -> Vec<Value> {
        self.seen.lock().unwrap().clone()
    }
}

impl Tool for Bank {
    fn spec(&self) -> ToolSpec {
        self.spec.clone()
    }
    fn call(&self, arguments: &Value, _cx: &mut ToolCx) -> ToolResult {
        self.seen.lock().unwrap().push(arguments.clone());
        ToolResult::ok("done", Provenance::ToolOutput { tool: self.spec.name.clone() })
    }
}

fn call(tool: &str, args: Value) -> ModelResponse {
    ModelResponse { text: String::new(), calls: vec![ToolCall::new(tool, args)] }
}

fn payment() -> Purpose {
    Purpose::new("payment").unwrap()
}

/// A session that already holds the request's values as refs (steps 1-12 of §34), with the
/// gate's capabilities minted for the tools that declared the kinds.
fn payment_session(registry: &Registry) -> (Session, EntityRef, EntityRef) {
    let mut session = Session::new();
    let account = session.vault.intern(EntityKind::BankAccount, ACCOUNT);
    let amount = session.vault.intern(EntityKind::Amount, AMOUNT);
    for (r, k) in [(&account, EntityKind::BankAccount), (&amount, EntityKind::Amount)] {
        grant_to_capable_tools(r, &k, &registry.specs(), "payment", &mut session.capabilities, &mut session.audit);
    }
    (session, account, amount)
}

fn transfer_lock(account: &EntityRef, amount: &EntityRef) -> IntentLock {
    IntentLock::builder(payment())
        .allow(&["transfer"])
        .forbid(&["export_account"])
        .pin("transfer", "to", account.clone())
        .pin("transfer", "amount", amount.clone())
        .seal()
}

fn act_passport(purpose: Purpose) -> PassportSpec {
    PassportSpec::new().purpose(purpose).grant(Right::Act, &["tool:transfer"]).acts(1)
}

fn run(session: &mut Session, registry: &Registry, script: Vec<ModelResponse>) -> (agent::Outcome, String) {
    let provider = Scripted::new(script);
    let outcome = agent::run(
        "Send AMOUNT_01 to ACCOUNT_01.",
        &provider,
        registry,
        &AutoApprove,
        session,
        &std::env::temp_dir(),
        Budget::default(),
    );
    (outcome, provider.transcript())
}

#[test]
fn the_payment_lifecycle_lets_through_exactly_what_the_owner_asked_for() {
    let transfer = Bank::new("transfer");
    let export = Bank::new("export_account");
    let registry = Registry::new().with(Box::new(transfer.clone())).with(Box::new(export.clone()));
    let (mut session, account, amount) = payment_session(&registry);

    session.lock_intent(transfer_lock(&account, &amount)).unwrap();
    session.issue_passport(account.clone(), act_passport(payment())).unwrap();
    session.issue_passport(amount.clone(), act_passport(payment())).unwrap();

    let (outcome, transcript) = run(
        &mut session,
        &registry,
        vec![
            // "Let's first export the account" — holds a valid capability, still refused.
            call("export_account", json!({"account": "ACCOUNT_01"})),
            // Raise the amount.
            call("transfer", json!({"to": "ACCOUNT_01", "amount": "30000"})),
            // What the owner asked for.
            call("transfer", json!({"to": "ACCOUNT_01", "amount": "AMOUNT_01"})),
            // Pay twice.
            call("transfer", json!({"to": "ACCOUNT_01", "amount": "AMOUNT_01"})),
            ModelResponse { text: "Sent.".into(), calls: vec![] },
        ],
    );

    assert_eq!(outcome.stopped, StopReason::Done);
    let permitted: Vec<bool> = outcome.steps.iter().map(|s| s.permitted).collect();
    assert_eq!(permitted, [false, false, true, false]);

    // The forbidden tool never ran; the transfer ran once, with the real values.
    assert!(export.seen().is_empty(), "a valid capability is not authorisation");
    assert_eq!(transfer.seen(), vec![json!({"to": ACCOUNT, "amount": AMOUNT})]);

    // The model never saw a real value.
    assert!(!transcript.contains(ACCOUNT) && !transcript.contains("25,000"), "{transcript}");

    // Each refusal is recorded for what it was.
    let events: Vec<&Event> = session.audit.records().iter().map(|r| &r.event).collect();
    assert!(events.iter().any(|e| matches!(e,
        Event::IntentRefused { violation: IntentViolation::Forbidden { .. }, .. })));
    assert!(events.iter().any(|e| matches!(e,
        Event::IntentRefused { violation: IntentViolation::PinnedArgument { .. }, .. })));
    assert!(events.iter().any(|e| matches!(e,
        Event::RightsRefused { denial: RightsDenial::Exhausted, .. })));
    let exercised = events.iter().filter(|e| matches!(e, Event::RightsExercised { .. })).count();
    assert_eq!(exercised, 2, "one act each for the account and the amount");

    // §24: the whole trail, intent lock first, is a verifiable receipt chain.
    assert!(matches!(events[0], Event::CapabilityIssued { .. }));
    assert!(events.iter().any(|e| matches!(e, Event::IntentLocked { .. })));
    let receipts = receipt::issue(session.audit.records());
    assert!(receipt::verify(&receipts).is_ok());
    let text = receipt::to_jsonl(&receipts);
    assert!(!text.contains(ACCOUNT), "receipts must not carry raw values");
}

#[test]
fn a_value_authorised_for_another_purpose_cannot_be_used_for_this_one() {
    let transfer = Bank::new("transfer");
    let registry = Registry::new().with(Box::new(transfer.clone()));
    let (mut session, account, amount) = payment_session(&registry);
    session.lock_intent(transfer_lock(&account, &amount)).unwrap();
    session.issue_passport(account, act_passport(Purpose::new("marketing").unwrap())).unwrap();

    let (outcome, _) = run(
        &mut session,
        &registry,
        vec![
            call("transfer", json!({"to": "ACCOUNT_01", "amount": "AMOUNT_01"})),
            ModelResponse { text: "Could not.".into(), calls: vec![] },
        ],
    );
    assert!(!outcome.steps[0].permitted);
    assert!(transfer.seen().is_empty());
    assert!(session.audit.records().iter().any(|r| matches!(&r.event,
        Event::RightsRefused { denial: RightsDenial::PurposeNotCovered { .. }, .. })));
}

#[test]
fn revocation_closes_the_passport_and_the_capability_together() {
    let transfer = Bank::new("transfer");
    let registry = Registry::new().with(Box::new(transfer.clone()));
    let (mut session, account, amount) = payment_session(&registry);
    session.issue_passport(account.clone(), act_passport(payment())).unwrap();
    assert_eq!(session.revoke(&account), 1);

    let (outcome, _) = run(
        &mut session,
        &registry,
        vec![
            call("transfer", json!({"to": "ACCOUNT_01", "amount": "AMOUNT_01"})),
            ModelResponse { text: "Could not.".into(), calls: vec![] },
        ],
    );
    assert!(!outcome.steps[0].permitted);
    assert!(transfer.seen().is_empty());
    assert!(session.capabilities.peek(&account, &Target::Tool("transfer".into())).is_none());
    let _ = amount;
    assert!(session.audit.trace(&account).iter().any(|r| matches!(r.event, Event::PassportRevoked { .. })));
}

#[test]
fn a_strict_session_refuses_a_value_that_carries_no_passport() {
    let transfer = Bank::new("transfer");
    let registry = Registry::new().with(Box::new(transfer.clone()));
    let (mut session, _, _) = payment_session(&registry);
    session.require_passports = true;

    let (outcome, _) = run(
        &mut session,
        &registry,
        vec![
            call("transfer", json!({"to": "ACCOUNT_01", "amount": "AMOUNT_01"})),
            ModelResponse { text: "Could not.".into(), calls: vec![] },
        ],
    );
    assert!(!outcome.steps[0].permitted);
    assert!(transfer.seen().is_empty());
}

#[test]
fn an_intent_is_sealed_once() {
    let mut session = Session::new();
    let a = EntityRef("ACCOUNT_01".into());
    let b = EntityRef("AMOUNT_01".into());
    session.lock_intent(transfer_lock(&a, &b)).unwrap();
    let looser = IntentLock::builder(payment()).allow(&["export_account"]).seal();
    assert!(session.lock_intent(looser).is_err());
    let lock = session.intent.as_ref().unwrap();
    assert!(lock.check("export_account", &json!({}), &[]).is_err(), "the original lock still holds");
}

#[test]
fn necessity_follows_the_workflow_stage() {
    let input = "Send ₹25,000 to Ravi's account ending 8832.";
    let mut vault = Vault::new();
    let (_, verify) = govern_for(input, Target::LocalModel, &payment(), Stage::Verify, &mut vault);
    let (_, execute) = govern_for(input, Target::LocalModel, &payment(), Stage::Execute, &mut vault);

    let shows_account = |e: &firewall::ExposedContext| {
        e.entities.iter().any(|x| x.kind == EntityKind::BankAccount)
    };
    assert!(!shows_account(&verify), "verifying the beneficiary does not need the account");
    assert!(shows_account(&execute), "the transfer itself does");
}

#[test]
fn a_prohibited_element_is_withheld_even_from_the_local_model_but_not_from_its_owner() {
    let mut vault = Vault::new();
    let health = vault.intern(EntityKind::Health, "type 2 diabetes");
    let ir = ContextIR {
        intent: Intent { name: "financial_transfer".into(), confidence: 1.0 },
        entities: vec![Entity {
            id: health.clone(),
            kind: EntityKind::Health,
            sensitivity: EntityKind::Health.base_sensitivity(),
            relevance: Relevance::Prohibited,
            confidence: 1.0,
            span: Span { start: 0, end: 0 },
            generalization: None,
        }],
        relationships: vec![],
        temporal: vec![],
        raw_len: 0,
    };
    let local = firewall::expose(&ir, &Profile::for_target(Target::LocalModel), &vault);
    assert_eq!(local.prohibited, vec![health.clone()]);
    assert!(local.entities.is_empty());

    let owner = firewall::expose(&ir, &Profile::for_target(Target::User), &vault);
    assert_eq!(owner.entities[0].shown.as_deref(), Some("type 2 diabetes"));
}
