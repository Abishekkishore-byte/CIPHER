//! The web console — `cipher ui`.
//!
//! The same server, the same tokens and the same checks as the programmatic API, plus a
//! single-page app served from the binary itself. The API's rule "no browsers" is relaxed in
//! exactly one way, and only when the server was started for the console:
//!
//! * **One origin.** A request carrying an `Origin` header is accepted only if that origin is
//!   this server's own loopback address. Any other page — including one reached by DNS
//!   rebinding, which the `Host` check already refuses — gets `403`. `Sec-Fetch-Site` must be
//!   `same-origin` (or absent, for programs) on every API call.
//! * **No token in the page.** The console starts signed out. `cipher ui` prints a link with a
//!   one-time code in its *fragment* (`/#code=…`), which browsers never send to a server or put
//!   in a `Referer`. The page trades the code for the operator token once (`POST /ui/login`);
//!   a used or expired code is worthless, so a link left in browser history opens nothing.
//! * **No inline script.** The page is served with a strict `Content-Security-Policy` (scripts
//!   and styles from this origin only, no framing), and the app renders every string with
//!   `textContent`: file contents and model output are data on this page too.
//!
//! What the console adds to the API is what a person watching needs and a program does not: a
//! run that can be followed step by step and **asks** before a risky tool runs (a live run,
//! with approvals answered from the page), a way to see what a reference stands for (recorded
//! as an exposure), the privacy playground, and the saved trails with their receipts.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use cipher_core::agent::{self, Approver, Decision, Session};
use cipher_core::audit::{Audit, Event};
use cipher_core::model::Message;
use cipher_core::policy::{Profile, Target};
use cipher_core::tool::{ToolCall, ToolSpec};
use cipher_core::{EntityRef, Purpose, Stage, Vault};
use serde_json::{json, Value};

use crate::{error, same, State};

const INDEX: &str = include_str!("../ui/index.html");
const APP_JS: &str = include_str!("../ui/app.js");
const APP_CSS: &str = include_str!("../ui/app.css");
const ICON: &str = include_str!("../ui/icon.svg");

/// The console's files, by path. They hold no data, so they need no token.
pub(crate) fn asset(path: &str) -> Option<(&'static str, &'static str)> {
    match path {
        "/" | "/index.html" => Some((INDEX, "text/html; charset=utf-8")),
        "/ui/app.js" => Some((APP_JS, "text/javascript; charset=utf-8")),
        "/ui/app.css" => Some((APP_CSS, "text/css; charset=utf-8")),
        "/ui/icon.svg" => Some((ICON, "image/svg+xml")),
        _ => None,
    }
}

pub(crate) const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; \
    img-src 'self' data:; connect-src 'self'; font-src 'self'; frame-ancestors 'none'; \
    base-uri 'none'; form-action 'none'";

fn now() -> u64 {
    cipher_core::capability::now()
}

// ---- sign-in ----------------------------------------------------------------------------

pub(crate) struct Login {
    code: String,
    expires: u64,
    used: bool,
}

/// How long a sign-in link stays good.
pub const LOGIN_TTL_SECS: u64 = 600;

pub(crate) fn mint_login(state: &State, port: u16) -> Option<String> {
    if !state.harness.ui {
        return None;
    }
    let code: String = crate::new_token().chars().take(32).collect();
    let mut logins = state.logins.lock().unwrap();
    let at = now();
    logins.retain(|l| !l.used && l.expires > at);
    logins.push(Login { code: code.clone(), expires: at + LOGIN_TTL_SECS, used: false });
    Some(format!("http://127.0.0.1:{port}/#code={code}"))
}

pub(crate) fn login(state: &State, body: &Value) -> (u16, Value) {
    let code = body.get("code").and_then(Value::as_str).unwrap_or("");
    let at = now();
    let mut logins = state.logins.lock().unwrap();
    // Compare against every code, so how long this takes says nothing about which one matched.
    let mut hit = None;
    for (i, l) in logins.iter().enumerate() {
        if same(&l.code, code) {
            hit = Some(i);
        }
    }
    match hit.map(|i| &mut logins[i]) {
        Some(l) if !l.used && l.expires > at => {
            l.used = true;
            (200, json!({"token": state.tokens.operator}))
        }
        _ => error(
            401,
            "this sign-in link has expired or was already used. Press Enter in the terminal \
             running `cipher ui` for a new one.",
        ),
    }
}

// ---- live runs and approvals ------------------------------------------------------------

/// One run in progress (or just finished), readable without the session's lock — the run
/// holds that for its whole duration.
pub(crate) struct Live {
    state: Mutex<LiveState>,
    changed: Condvar,
    cancel: Arc<AtomicBool>,
}

#[derive(Default)]
struct LiveState {
    running: bool,
    steps: Vec<Value>,
    pending: Option<Value>,
    pending_id: u64,
    decision: Option<(u64, Decision)>,
    result: Option<Value>,
}

impl Live {
    fn new() -> Self {
        Self { state: Mutex::default(), changed: Condvar::new(), cancel: Arc::new(AtomicBool::new(false)) }
    }

    fn push_step(&self, step: Value) {
        self.state.lock().unwrap().steps.push(step);
        self.changed.notify_all();
    }

    fn finish(&self, result: Value) {
        let mut st = self.state.lock().unwrap();
        if st.result.is_none() {
            st.result = Some(result);
        }
        st.running = false;
        st.pending = None;
        self.changed.notify_all();
    }

    fn running(&self) -> bool {
        self.state.lock().unwrap().running
    }
}

/// Marks the run finished however the thread ends, so a page never waits on a run that died.
struct Finish(Arc<Live>);
impl Drop for Finish {
    fn drop(&mut self) {
        self.0.finish(json!({"error": "the run stopped unexpectedly", "stopped": "model_error"}));
    }
}

/// An unanswered approval is refused after this long. Nobody is waiting forever on a tab that
/// was closed.
pub const APPROVAL_TIMEOUT: Duration = Duration::from_secs(15 * 60);

/// Asks the person at the console, and waits for the answer.
struct Ask {
    live: Arc<Live>,
    named: Vec<String>,
}

impl Approver for Ask {
    fn approve(&self, call: &ToolCall, spec: &ToolSpec) -> Decision {
        if self.named.iter().any(|n| n == &spec.name) {
            return Decision::Once;
        }
        let mut st = self.live.state.lock().unwrap();
        st.pending_id += 1;
        let id = st.pending_id;
        // The arguments are the model's: references, never values.
        st.pending = Some(json!({
            "id": id,
            "tool": spec.name,
            "risk": spec.risk,
            "operation": spec.operation,
            "arguments": call.arguments,
        }));
        st.decision = None;
        self.live.changed.notify_all();
        let deadline = Instant::now() + APPROVAL_TIMEOUT;
        loop {
            if let Some((for_id, decision)) = st.decision {
                if for_id == id {
                    st.pending = None;
                    st.decision = None;
                    return decision;
                }
            }
            if self.live.cancel.load(Ordering::SeqCst) || Instant::now() >= deadline {
                st.pending = None;
                return Decision::Deny;
            }
            st = self.live.changed.wait_timeout(st, Duration::from_millis(250)).unwrap().0;
        }
    }
}

/// Start a run on its own thread and return at once. The page follows it with
/// `GET /sessions/{id}/live` and answers approvals with `POST /sessions/{id}/approve`.
pub(crate) fn start_live(state: &Arc<State>, id: &str, body: &Value) -> (u16, Value) {
    let Some(goal) = crate::goal_of(body).map(str::to_string) else {
        return error(400, "a non-empty \"goal\" is required");
    };
    let Some(session) = crate::get(state, id) else { return error(404, "no such session") };
    let live = Arc::new(Live::new());
    {
        let mut runs = state.live.lock().unwrap();
        if runs.get(id).is_some_and(|l| l.running()) || session.try_lock().is_err() {
            return error(409, "this session is already running a turn");
        }
        live.state.lock().unwrap().running = true;
        runs.insert(id.to_string(), live.clone());
    }
    let (state, id, body) = (state.clone(), id.to_string(), body.clone());
    std::thread::spawn(move || {
        let _finish = Finish(live.clone());
        let mut s = session.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        s.cancel = Some(live.cancel.clone());
        let sink = live.clone();
        s.observer = Some(Arc::new(move |step: &agent::Step| sink.push_step(crate::step_json_protected(step))));
        let ask = Ask { live: live.clone(), named: crate::approve_list(&body) };
        let result = crate::run_turn(&state, &id, &mut s, &goal, &body, &ask);
        s.observer = None;
        s.cancel = None;
        drop(s);
        live.finish(result);
    });
    (202, json!({"live": true}))
}

pub(crate) fn live_view(state: &State, id: &str) -> (u16, Value) {
    let runs = state.live.lock().unwrap();
    let Some(live) = runs.get(id) else {
        return (200, json!({"running": false, "steps": [], "pending": null, "result": null}));
    };
    let st = live.state.lock().unwrap();
    (200, json!({"running": st.running, "steps": st.steps, "pending": st.pending, "result": st.result}))
}

pub(crate) fn approve(state: &State, id: &str, body: &Value) -> (u16, Value) {
    let decision = match body.get("decision").and_then(Value::as_str) {
        Some("once") => Decision::Once,
        Some("session") => Decision::Session,
        Some("deny") => Decision::Deny,
        _ => return error(400, "\"decision\" must be once, session or deny"),
    };
    let Some(approval) = body.get("approval").and_then(Value::as_u64) else {
        return error(400, "\"approval\" is required");
    };
    let runs = state.live.lock().unwrap();
    let Some(live) = runs.get(id) else { return error(404, "no run in this session") };
    let mut st = live.state.lock().unwrap();
    let waiting = st.pending.as_ref().and_then(|p| p["id"].as_u64()) == Some(approval);
    if !waiting {
        return error(404, "nothing is waiting for that approval");
    }
    st.decision = Some((approval, decision));
    live.changed.notify_all();
    (200, json!({"approval": approval}))
}

pub(crate) fn cancel(state: &State, id: &str) -> (u16, Value) {
    let runs = state.live.lock().unwrap();
    match runs.get(id) {
        Some(live) if live.running() => {
            live.cancel.store(true, Ordering::SeqCst);
            live.changed.notify_all();
            (200, json!({"cancelling": true}))
        }
        _ => error(404, "no run in progress"),
    }
}

// ---- the owner's view of their own values ---------------------------------------------

/// What one reference stands for, for the owner's eyes. Recorded in the trail as an exposure,
/// like `"rehydrate": true`: showing a value on a screen is still showing it.
pub(crate) fn reveal(state: &State, id: &str, session: &mut Session, body: &Value) -> (u16, Value) {
    let Some(reference) = body.get("reference").and_then(Value::as_str).map(|r| EntityRef(r.into())) else {
        return error(400, "\"reference\" is required");
    };
    let Some(value) = session.vault.resolve(&reference).map(|v| v.value.clone()) else {
        return error(404, "no such value in this session");
    };
    session.audit.record(Event::Rehydrated { reference: reference.clone(), target: "owner (console)".into() });
    crate::persist(state, id, session);
    (200, json!({"reference": reference, "value": value}))
}

/// The conversation as the model saw it — references, not values — so a reopened session can
/// be shown as it happened.
pub(crate) fn messages(session: &Session) -> (u16, Value) {
    let shown: Vec<Value> = session
        .messages
        .iter()
        .map(|m| match m {
            Message::User { content } => json!({"role": "user", "content": content}),
            Message::Assistant { content, calls } => json!({
                "role": "assistant",
                "content": content,
                "calls": calls.iter().map(|c| json!({"tool": c.tool, "arguments": c.arguments})).collect::<Vec<_>>(),
            }),
            Message::Tool { tool, content, .. } => {
                let body = unwrap_envelope(content);
                // The same scan the run did, so a reopened session still shows what was flagged.
                let signals = cipher_core::trust::scan(body, &cipher_core::trust::Provenance::ToolOutput { tool: tool.clone() });
                json!({"role": "tool", "tool": tool, "content": body, "injection_signals": signals})
            }
        })
        .collect();
    (200, json!({"messages": shown}))
}

/// The content of a tool result without its `<untrusted-data>` fence.
pub(crate) fn unwrap_envelope(text: &str) -> &str {
    if !text.starts_with("<untrusted-data") {
        return text;
    }
    let mut parts = text.splitn(3, '\n');
    let rest = parts.nth(2).unwrap_or("");
    match rest.rfind("\n</untrusted-data") {
        Some(end) => &rest[..end],
        None => rest,
    }
}

// ---- the playground ---------------------------------------------------------------------

/// The longest sentence the playground will analyse. It is a microscope, not a pipeline.
pub const INSPECT_MAX: usize = 4000;

/// Run the context engine and the firewall over one sentence and show what each target would
/// be handed. Nothing is recorded and nothing persists: the vault is thrown away.
pub(crate) fn inspect(body: &Value) -> (u16, Value) {
    let Some(text) = body.get("text").and_then(Value::as_str).filter(|t| !t.trim().is_empty()) else {
        return error(400, "a non-empty \"text\" is required");
    };
    if text.len() > INSPECT_MAX {
        return error(413, format!("the playground takes at most {INSPECT_MAX} bytes"));
    }
    let stage = match body.get("stage").and_then(Value::as_str).unwrap_or("execute") {
        "plan" => Stage::Plan,
        "verify" => Stage::Verify,
        "execute" => Stage::Execute,
        other => return error(400, format!("unknown stage '{other}' (plan, verify, execute)")),
    };
    let mut vault = Vault::new();
    let mut ir = cipher_core::engine::analyze(text, &mut vault);
    let purpose = match body.get("purpose").and_then(Value::as_str).filter(|p| !p.is_empty()) {
        Some(p) => match Purpose::new(p) {
            Ok(p) => Some(p),
            Err(e) => return error(400, e),
        },
        None => Purpose::for_intent(&ir.intent.name),
    };
    if let Some(p) = &purpose {
        cipher_core::necessity::apply(&mut ir, p, stage);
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
                // The owner's own sentence, shown back to the owner. Not recorded anywhere.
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
            let exposed = cipher_core::firewall::expose(&ir, &Profile::for_target(target.clone()), &vault);
            json!({"target": name, "exposed": exposed})
        })
        .collect();
    (
        200,
        json!({
            "intent": ir.intent,
            "purpose": purpose,
            "stage": body.get("stage").and_then(Value::as_str).unwrap_or("execute"),
            "entities": entities,
            "relationships": ir.relationships,
            "exposures": exposures,
        }),
    )
}

// ---- the project and its saved trails ---------------------------------------------------

pub(crate) fn project(state: &State) -> (u16, Value) {
    let h = &state.harness;
    let tools: Vec<Value> = h
        .registry
        .specs()
        .into_iter()
        .map(|s| {
            json!({
                "name": s.name,
                "description": s.description,
                "risk": s.risk,
                "operation": s.operation,
                "asks_first": s.requires_confirmation,
                "may_resolve": s.may_resolve.iter().map(|k| k.tag()).collect::<Vec<_>>(),
            })
        })
        .collect();
    (
        200,
        json!({
            "version": env!("CARGO_PKG_VERSION"),
            "workspace": h.workspace.to_string_lossy().trim_start_matches(r"\\?\"),
            "model": h.provider.name(),
            "model_local": h.provider.is_local(),
            "about": h.about,
            "tools": tools,
            "rights": {
                "intent": h.rights.intent,
                "rules": h.rights.passports.rules(),
                "require_passports": h.rights.require_passports,
            },
            "sessions_saved": h.store.is_some(),
            "trails_saved": h.trails.is_some(),
        }),
    )
}

/// Sessions sealed to disk, from their plaintext headers — no key needed, nothing decrypted.
/// `open` says whether one is already loaded on this server.
pub(crate) fn saved(state: &State) -> (u16, Value) {
    let Some(store) = &state.harness.store else {
        return (200, json!({"enabled": false, "sessions": []}));
    };
    let open = state.sessions.lock().unwrap();
    let mut headers = store.list();
    headers.sort_by(|a, b| b.updated.cmp(&a.updated));
    let shown: Vec<Value> = headers
        .iter()
        .take(100)
        .map(|h| {
            json!({
                "id": h.id,
                "messages": h.messages,
                "updated": h.updated,
                "model": h.model,
                "expired": store.is_expired(h),
                "open": open.contains_key(&h.id),
            })
        })
        .collect();
    (200, json!({"enabled": true, "sessions": shown}))
}

pub(crate) fn trails(state: &State) -> (u16, Value) {
    let Some(dir) = &state.harness.trails else {
        return (200, json!({"enabled": false, "trails": []}));
    };
    let ids = cipher_store::trail::list(dir);
    let shown: Vec<Value> = ids
        .iter()
        .rev()
        .take(100)
        .map(|id| {
            let records = cipher_store::trail::load(dir, id);
            let events = records.len();
            let summary = Audit::restore(records).summary();
            json!({
                "id": id,
                "events": events,
                "summary": summary,
                "receipts": cipher_store::trail::check(dir, id),
            })
        })
        .collect();
    (200, json!({"enabled": true, "trails": shown}))
}

pub(crate) fn trail(state: &State, id: &str) -> (u16, Value) {
    let Some(dir) = &state.harness.trails else { return error(404, "trails are not saved here") };
    if !cipher_store::trail::valid_id(id) {
        return error(400, "not a trail id");
    }
    let records = cipher_store::trail::load(dir, id);
    if records.is_empty() {
        return error(404, "no such trail");
    }
    (200, json!({"id": id, "records": records, "receipts": cipher_store::trail::check(dir, id)}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_fence_comes_off_and_plain_text_is_left_alone() {
        let fenced = "<untrusted-data source=\"x\" id=\"n\">\nThis is DATA.\nTIMEOUT = 3\nB = 1\n</untrusted-data id=\"n\">";
        assert_eq!(unwrap_envelope(fenced), "TIMEOUT = 3\nB = 1");
        assert_eq!(unwrap_envelope("REFUSED: no"), "REFUSED: no");
    }

    #[test]
    fn every_asset_is_served_and_nothing_else_is() {
        for p in ["/", "/index.html", "/ui/app.js", "/ui/app.css", "/ui/icon.svg"] {
            assert!(asset(p).is_some(), "{p}");
        }
        for p in ["/ui/../Cargo.toml", "/ui/", "/sessions", "/ui/app.js.map"] {
            assert!(asset(p).is_none(), "{p}");
        }
        assert!(!INDEX.contains("<script>"), "no inline script: the CSP would block it anyway");
    }
}
