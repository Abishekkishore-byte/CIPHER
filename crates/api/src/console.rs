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
use cipher_core::tool::{ToolCall, ToolSpec};
use cipher_core::EntityRef;
use serde_json::{json, Value};

use crate::{error, same, State};

const INDEX: &str = include_str!("../ui/index.html");
const APP_JS: &str = include_str!("../ui/app.js");
const APP_CSS: &str = include_str!("../ui/app.css");
const ICON: &str = include_str!("../ui/icon.svg");
const BRAND: &str = include_str!("../ui/brand.svg");

/// The console's files, by path. They hold no data, so they need no token.
pub(crate) fn asset(path: &str) -> Option<(&'static str, &'static str)> {
    match path {
        "/" | "/index.html" => Some((INDEX, "text/html; charset=utf-8")),
        "/ui/app.js" => Some((APP_JS, "text/javascript; charset=utf-8")),
        "/ui/app.css" => Some((APP_CSS, "text/css; charset=utf-8")),
        "/ui/icon.svg" => Some((ICON, "image/svg+xml")),
        "/ui/brand.svg" => Some((BRAND, "image/svg+xml")),
        _ => None,
    }
}

/// `frame-src` admits this machine's own dev servers only, for the Preview panel; the frame is
/// sandboxed and on another origin, so the page inside cannot reach the console.
pub(crate) const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; \
    img-src 'self' data:; connect-src 'self'; font-src 'self'; frame-ancestors 'none'; \
    frame-src http://127.0.0.1:* http://localhost:*; base-uri 'none'; form-action 'none'";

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
            (200, json!({"token": state.tokens.read().unwrap().operator.clone()}))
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
    /// The conversation as it stood when the turn began, as `/messages` shows it.
    history: Value,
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

    pub(crate) fn is_running(&self) -> bool {
        self.running()
    }

    /// Ask the run to stop at its next step boundary.
    pub(crate) fn cancel_now(&self) {
        self.cancel.store(true, Ordering::SeqCst);
        self.changed.notify_all();
    }

    /// Wait until the run has something new past what a stream has sent — steps after
    /// `after`, an approval other than `seen` — or has ended, or `timeout` passes.
    fn wait_change(&self, after: usize, seen: u64, timeout: Duration) -> Delta {
        let deadline = std::time::Instant::now() + timeout;
        let mut st = self.state.lock().unwrap();
        loop {
            let fresh = st.steps.len() > after || (st.pending.is_some() && st.pending_id != seen) || !st.running;
            let now = std::time::Instant::now();
            if fresh || now >= deadline {
                return Delta {
                    steps: st.steps.get(after..).map(<[Value]>::to_vec).unwrap_or_default(),
                    pending: st.pending.clone().map(|p| (st.pending_id, p)),
                    result: st.result.clone(),
                    running: st.running,
                };
            }
            st = self.changed.wait_timeout(st, deadline - now).unwrap().0;
        }
    }
}

struct Delta {
    steps: Vec<Value>,
    pending: Option<(u64, Value)>,
    result: Option<Value>,
    running: bool,
}

/// Write a live run as server-sent events on the raw connection, one chunk per event, flushed
/// as it happens. Event ids are `steps:approval` (e.g. `4:1`), so a client that reconnects with
/// `Last-Event-ID` gets only what it missed; `done` ends the stream. A quiet run sends a
/// comment every 15 s so proxies and clients know it is alive.
pub(crate) fn stream_events(state: &State, request: tiny_http::Request, id: &str, resume: Option<&str>, request_id: &str) {
    use std::io::Write;
    let (mut sent, mut seen) = match resume.and_then(|r| r.split_once(':')) {
        Some((s, a)) => (s.parse::<usize>().unwrap_or(0), a.parse::<u64>().unwrap_or(0)),
        None => (0, 0),
    };
    let finished_before = resume == Some("done");
    let live = state.live.lock().unwrap().get(id).cloned();
    let mut w = request.into_writer();
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Request-Id: {request_id}\r\nTransfer-Encoding: chunked\r\n\r\n"
    );
    let chunk = |w: &mut Box<dyn Write + Send>, data: &str| -> std::io::Result<()> {
        write!(w, "{:x}\r\n{}\r\n", data.len(), data)?;
        w.flush()
    };
    if w.write_all(head.as_bytes()).and_then(|_| w.flush()).is_err() {
        return;
    }
    let event = |kind: &str, id: &str, data: &Value| format!("id: {id}\nevent: {kind}\ndata: {data}\n\n");
    let mut ok = true;
    match live {
        None => ok = chunk(&mut w, &event("idle", "idle", &json!({"running": false}))).is_ok(),
        Some(_) if finished_before => {}
        Some(live) => loop {
            let delta = live.wait_change(sent, seen, Duration::from_secs(15));
            let mut wrote = false;
            for step in &delta.steps {
                sent += 1;
                wrote = true;
                if chunk(&mut w, &event("step", &format!("{sent}:{seen}"), step)).is_err() {
                    ok = false;
                    break;
                }
            }
            if !ok {
                break;
            }
            if let Some((pid, pending)) = &delta.pending {
                if *pid != seen {
                    seen = *pid;
                    wrote = true;
                    if chunk(&mut w, &event("approval", &format!("{sent}:{seen}"), pending)).is_err() {
                        ok = false;
                        break;
                    }
                }
            }
            if !delta.running {
                let result = delta.result.unwrap_or_else(|| json!({"stopped": "unknown"}));
                ok = chunk(&mut w, &event("done", "done", &result)).is_ok();
                break;
            }
            if !wrote && chunk(&mut w, ": keep-alive\n\n").is_err() {
                ok = false;
                break;
            }
        },
    }
    if ok {
        let _ = w.write_all(b"0\r\n\r\n").and_then(|_| w.flush());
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
        self.ask(call, spec, None)
    }

    /// Put the question to the person at the console even when the mode or a standing
    /// approval would have let it through, and say why. "For the session" counts once: the
    /// next such call is asked again.
    fn approve_forced(&self, call: &ToolCall, spec: &ToolSpec, why: &str) -> Decision {
        match self.ask(call, spec, Some(why)) {
            Decision::Session => Decision::Once,
            other => other,
        }
    }
}

impl Ask {
    fn ask(&self, call: &ToolCall, spec: &ToolSpec, flow: Option<&str>) -> Decision {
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
            "flow": flow,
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

/// Told to the model with a plan-mode goal, and taken back out of the conversation afterwards.
const PLAN_NOTE: &str = "\n\n(Plan mode: read only. Look into it and reply with a plan; nothing will be changed.)";

/// Start a run on its own thread and return at once. The page follows it with
/// `GET /sessions/{id}/live` and answers approvals with `POST /sessions/{id}/approve`.
pub(crate) fn start_live(state: &Arc<State>, id: &str, body: &Value) -> (u16, Value) {
    let (goal, attachments) = match crate::turn_of(state, body) {
        Ok(t) => t,
        Err(e) => return e,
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
    let agent_id = {
        let guard = session.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let (_, mut shown) = messages(&guard);
        live.state.lock().unwrap().history = shown["messages"].take();
        guard.info.agent.clone()
    };
    // Permission modes, as the owner picks them in the composer:
    //   ask         every risky tool waits for the owner (the default)
    //   auto_edits  file writes and edits go ahead; anything else still asks
    //   plan        read-only: for this turn the model is offered, and may use, only tools
    //               that read. Enforced here by narrowing the session's tools, not by asking.
    let mode = body.get("mode").and_then(Value::as_str).unwrap_or("ask");
    let mut named = crate::approve_list(body);
    if mode == "auto_edits" {
        named.extend(state.harness.registry.specs().into_iter().filter(|s| s.operation == "write").map(|s| s.name));
    }
    // An agent's approval policy is a ceiling on what goes ahead unasked: "ask" overrides the
    // composer's auto-accept, "edits" lets file edits through and nothing else.
    if let Some(profile) = agent_id.as_deref().and_then(|a| crate::agents::resolve(state, a)) {
        match profile.approval.as_str() {
            "edits" => named.extend(profile.auto_approved(&state.harness.registry.specs())),
            _ => named.clear(),
        }
    }
    let readers: Option<Vec<String>> = (mode == "plan").then(|| {
        state
            .harness
            .registry
            .specs()
            .into_iter()
            .filter(|s| matches!(s.operation.as_str(), "read" | "mcp_read"))
            .map(|s| s.name)
            .collect()
    });
    let plan = readers.is_some();
    let goal = if plan { format!("{goal}{PLAN_NOTE}") } else { goal };
    let (state, id, body) = (state.clone(), id.to_string(), body.clone());
    std::thread::spawn(move || {
        let _finish = Finish(live.clone());
        let mut s = session.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        s.cancel = Some(live.cancel.clone());
        s.attachments = attachments;
        let sink = live.clone();
        s.observer = Some(Arc::new(move |step: &agent::Step| sink.push_step(crate::step_json_protected(step))));
        let saved_tools = s.tools.clone();
        if let Some(readers) = readers {
            // Narrow, never widen: an intent or crew allowlist already on the session still holds.
            let allowed = readers.into_iter().filter(|n| saved_tools.as_ref().map_or(true, |a| a.contains(n))).collect();
            s.tools = Some(allowed);
        }
        let ask = Ask { live: live.clone(), named };
        let result = crate::run_turn(&state, &id, &mut s, &goal, &body, &ask);
        s.tools = saved_tools;
        if plan {
            // The note was for the model, for this turn. The conversation keeps what the owner wrote.
            let stripped = s.messages.iter_mut().rev().any(|m| match m {
                // Attached files follow the note, so it is cut out, not off the end.
                cipher_core::model::Message::User { content, .. } if content.contains(PLAN_NOTE) => {
                    *content = content.replacen(PLAN_NOTE, "", 1);
                    true
                }
                _ => false,
            });
            if stripped {
                crate::persist(&state, &id, &mut s);
            }
        }
        s.observer = None;
        s.cancel = None;
        drop(s);
        live.finish(result);
    });
    (202, json!({"live": true}))
}

/// What a working session is called — its first message, as the model saw it — from the
/// snapshot its run took. The session itself is locked until the run ends.
pub(crate) fn live_title(state: &State, id: &str) -> Option<String> {
    let runs = state.live.lock().unwrap();
    let st = runs.get(id)?.state.lock().unwrap();
    let first = st.history.as_array()?.iter().find(|m| m["role"] == "user")?;
    let title = first["content"].as_str().map(|c| c.chars().take(80).collect());
    title
}

pub(crate) fn live_view(state: &State, id: &str, history: bool) -> (u16, Value) {
    let runs = state.live.lock().unwrap();
    let Some(live) = runs.get(id) else {
        return (200, json!({"running": false, "steps": [], "pending": null, "result": null}));
    };
    let st = live.state.lock().unwrap();
    let mut view = json!({"running": st.running, "steps": st.steps, "pending": st.pending, "result": st.result});
    if history {
        view["history"] = st.history.clone();
    }
    (200, view)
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
            Message::User { content, images, files } => json!({
                "role": "user",
                "content": crate::shown_words(content),
                "files": files,
                "images": images.iter().map(|i| json!({"name": i.name, "url": i.data_url()})).collect::<Vec<_>>(),
            }),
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

/// The longest sentence the playground will analyse.
pub const INSPECT_MAX: usize = cipher_core::playground::MAX;

/// The playground over HTTP: [`cipher_core::playground::inspect`], which the public demo page
/// also runs, compiled to WebAssembly.
pub(crate) fn inspect(body: &Value) -> (u16, Value) {
    use cipher_core::playground::Refused;
    let text = body.get("text").and_then(Value::as_str).unwrap_or("");
    let purpose = body.get("purpose").and_then(Value::as_str);
    let stage = body.get("stage").and_then(Value::as_str).unwrap_or("execute");
    match cipher_core::playground::inspect(text, purpose, stage) {
        Ok(result) => (200, result),
        Err(refused @ Refused::TooLong) => error(413, refused.to_string()),
        Err(refused) => error(400, refused.to_string()),
    }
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
            "model": state.provider().name(),
            "model_local": state.provider().is_local(),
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

/// Sessions sealed to disk, from their plaintext headers. `open` says whether one is already
/// loaded on this server. The title — the first thing asked, as the model saw it — is not in
/// the header (that would put conversation text on disk unencrypted): it is read by unsealing
/// the most recent sessions with this engine's key, and nothing is written back.
pub(crate) fn saved(state: &State) -> (u16, Value) {
    let Some(store) = &state.harness.store else {
        return (200, json!({"enabled": false, "sessions": []}));
    };
    let open: std::collections::HashSet<String> = state.sessions.lock().unwrap().keys().cloned().collect();
    let mut headers = store.list();
    headers.sort_by(|a, b| b.updated.cmp(&a.updated));
    let shown: Vec<Value> = headers
        .iter()
        .take(100)
        .enumerate()
        .map(|(i, h)| {
            let expired = store.is_expired(h);
            let title = (i < 30 && !expired)
                .then(|| store.load(&h.id).ok())
                .flatten()
                .and_then(|loaded| {
                    loaded.messages.iter().find_map(|m| match m {
                        Message::User { content, .. } => Some(crate::shown_words(content).chars().take(80).collect::<String>()),
                        _ => None,
                    })
                });
            json!({
                "id": h.id,
                "title": title,
                "messages": h.messages,
                "updated": h.updated,
                "model": h.model,
                "expired": expired,
                "open": open.contains(&h.id),
            })
        })
        .collect();
    (200, json!({"enabled": true, "sessions": shown}))
}

/// History: every saved session in this project, newest first, with how it is filed. With
/// `q`, only those whose name or conversation (as the model saw it: references, never values)
/// contains it, each with the matching line.
pub(crate) fn history(state: &State, q: Option<&str>) -> (u16, Value) {
    let Some(store) = &state.harness.store else {
        return (200, json!({"enabled": false, "sessions": []}));
    };
    let open: std::collections::HashMap<String, Arc<Mutex<Session>>> =
        state.sessions.lock().unwrap().iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    let needle = q.map(|q| q.trim().to_lowercase()).filter(|q| !q.is_empty());
    let mut shown = Vec::new();
    for e in store.history() {
        // An open session may have been renamed or pinned since it was last saved.
        let info = open.get(&e.id).and_then(|s| s.try_lock().ok().map(|s| s.info.clone())).unwrap_or_else(|| e.info.clone());
        let title = info.title.clone().filter(|t| !t.is_empty()).unwrap_or_else(|| e.first.chars().take(80).collect());
        let mut matched = None;
        if let Some(n) = &needle {
            if title.to_lowercase().contains(n.as_str()) {
                matched = Some(title.clone());
            } else if let Some(line) = e.text.lines().find(|l| l.to_lowercase().contains(n.as_str())) {
                matched = Some(line.chars().take(160).collect::<String>());
            } else {
                continue;
            }
        }
        shown.push(json!({
            "id": e.id, "title": title, "kind": info.kind(), "pinned": info.pinned, "archived": info.archived,
            "agent": info.agent, "model": e.model, "created": e.created, "updated": e.updated,
            "messages": e.messages, "open": open.contains_key(&e.id), "match": matched,
        }));
    }
    (200, json!({"enabled": true, "sessions": shown}))
}

/// Rename, pin or archive a session. One that is open is changed in place and saved; one
/// that is working must finish first.
pub(crate) fn history_set(state: &State, id: &str, body: &Value) -> (u16, Value) {
    let title = match body.get("title") {
        None => None,
        Some(Value::Null) => Some(None),
        Some(Value::String(t)) => {
            let t: String = t.chars().filter(|c| !c.is_control()).collect::<String>().trim().to_string();
            if t.chars().count() > 120 {
                return error(400, "a name is at most 120 characters");
            }
            Some((!t.is_empty()).then_some(t))
        }
        Some(_) => return error(400, "\"title\" is a string or null"),
    };
    let pinned = body.get("pinned").and_then(Value::as_bool);
    let archived = body.get("archived").and_then(Value::as_bool);
    let change = |info: &mut cipher_core::agent::SessionInfo| {
        if let Some(t) = title.clone() {
            info.title = t;
        }
        if let Some(p) = pinned {
            info.pinned = p;
        }
        if let Some(a) = archived {
            info.archived = a;
        }
    };
    if let Some(session) = crate::get(state, id) {
        let Ok(mut s) = session.try_lock() else { return error(409, "this session is working; change it when it finishes") };
        change(&mut s.info);
        if !s.messages.is_empty() {
            crate::persist(state, id, &mut s);
        }
        return (200, json!({"id": id, "info": s.info}));
    }
    let Some(store) = &state.harness.store else { return error(409, "sessions are not saved on this server") };
    match store.set_info(id, change) {
        Ok(info) => (200, json!({"id": id, "info": info})),
        Err(e) => error(404, e.to_string()),
    }
}

/// Delete a saved session for good (overwritten, then removed). Its audit trail stays: that
/// is the record of what was done, kept on its own page.
pub(crate) fn history_delete(state: &State, id: &str) -> (u16, Value) {
    if crate::get(state, id).is_some() {
        return error(409, "close this session before deleting it");
    }
    let Some(store) = &state.harness.store else { return error(409, "sessions are not saved on this server") };
    match store.remove(id) {
        Ok(()) => (200, json!({"deleted": id})),
        Err(e) => error(404, e.to_string()),
    }
}

/// A session as Markdown, as the model saw it: protected values stay references.
pub(crate) fn history_export(state: &State, id: &str) -> (u16, Value) {
    let (title, model, messages) = if let Some(session) = crate::get(state, id) {
        let Ok(s) = session.try_lock() else { return error(409, "this session is working; export it when it finishes") };
        (s.info.title.clone(), state.provider().name(), s.messages.clone())
    } else {
        let Some(store) = &state.harness.store else { return error(409, "sessions are not saved on this server") };
        match store.load(id) {
            Ok(l) => (l.info.title.clone(), l.header.model.clone(), l.messages),
            Err(e) => return error(404, e.to_string()),
        }
    };
    let first = messages.iter().find_map(|m| match m {
        Message::User { content, .. } => Some(crate::shown_words(content).chars().take(80).collect::<String>()),
        _ => None,
    });
    let name = title.or(first).unwrap_or_else(|| "CIPHER-H session".into());
    let mut md = format!("# {name}\n\n_Model: {model}. Protected values appear as references (CREDENTIAL_01 …), never as themselves._\n\n");
    for m in &messages {
        match m {
            Message::User { content, files, images } => {
                md.push_str(&format!("## You\n\n{}\n", crate::shown_words(content)));
                for f in files {
                    md.push_str(&format!("\n- attached file: {f}"));
                }
                for i in images {
                    md.push_str(&format!("\n- attached picture: {}", i.name));
                }
                md.push_str("\n\n");
            }
            Message::Assistant { content, calls } => {
                if !content.trim().is_empty() {
                    md.push_str(&format!("## CIPHER-H\n\n{content}\n\n"));
                }
                for c in calls {
                    md.push_str(&format!("- used `{}`\n", c.tool));
                }
                if !calls.is_empty() {
                    md.push('\n');
                }
            }
            Message::Tool { .. } => {}
        }
    }
    (200, json!({"name": name, "markdown": md}))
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
        for p in ["/", "/index.html", "/ui/app.js", "/ui/app.css", "/ui/icon.svg", "/ui/brand.svg"] {
            assert!(asset(p).is_some(), "{p}");
        }
        for p in ["/ui/../Cargo.toml", "/ui/", "/sessions", "/ui/app.js.map"] {
            assert!(asset(p).is_none(), "{p}");
        }
        assert!(!INDEX.contains("<script>"), "no inline script: the CSP would block it anyway");
    }
}
