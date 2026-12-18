//! # cipher-api — the harness over HTTP, on this machine only
//!
//! ```text
//! GET    /health                      no auth; says only that the server is up
//! GET    /sessions                    viewer   list sessions (counts, never values)
//! POST   /sessions                    operator create one: {"resume", "intent", "passports",
//!                                              "require_passports"} (all optional)
//! GET    /sessions/{id}               viewer   one session's counts
//! DELETE /sessions/{id}               operator drop it from memory
//! POST   /sessions/{id}/run           operator {"goal", "approve": [tools], "rehydrate", "crew"}
//! POST   /sessions/{id}/tool          operator {"tool", "arguments", "approve", "rehydrate"}
//! GET    /sessions/{id}/audit         viewer   the trail
//! GET    /sessions/{id}/privacy       viewer   counters and a trace per reference
//! POST   /sessions/{id}/intent        operator seal the session's intent, once
//! POST   /sessions/{id}/passports     operator issue one value's passport, once
//! POST   /sessions/{id}/revoke        operator {"reference"}: withdraw every right over it
//! GET    /sessions/{id}/rights        viewer   the sealed intent, the rules, every passport
//! GET    /project                     viewer   model, tools, policy (no data)
//! GET    /trails, /trails/{id}        viewer   saved trails and their receipt check
//! GET    /saved                       viewer   sessions sealed to disk (headers only)
//! POST   /inspect                     operator the privacy playground: one sentence, every target
//! GET    /sessions/{id}/messages      operator the conversation as the model saw it
//! POST   /sessions/{id}/reveal        operator {"reference"}: what it stands for (recorded)
//! ```
//!
//! With [`Harness::ui`] set (`cipher ui`), the same server also serves the web console at `/`,
//! and a live run (`"interactive": true`) that asks before risky tools — see [`console`].
//!
//! An API is a new way in, so most of this module is about what it refuses:
//!
//! * **Loopback only.** The listener binds `127.0.0.1` and there is no option to bind anything
//!   else: without TLS, a token on a network is a token in the clear.
//! * **Not for browsers.** A request with an `Origin` header is refused, and `Host` must be
//!   this server's loopback address. A web page cannot know the token, but refusing it at the
//!   door also closes DNS-rebinding and any request-forgery variant not thought of yet. POST
//!   bodies must be `application/json`, which a plain HTML form cannot send.
//! * **Two scopes.** The operator token runs things; the viewer token only reads counts,
//!   trails and traces. Both are compared in constant time.
//! * **References by default.** A reply or tool result comes back with `CREDENTIAL_01` in it,
//!   not the key: API clients are programs, and programs log. `"rehydrate": true` returns
//!   real values, for the operator only.
//! * **Unattended means deny.** No human is present to approve, so a tool that needs approval
//!   is refused unless the request names it in `"approve"`.
//! * **Rights only narrow.** The server's intent and passport rules (from the project) apply to
//!   every session; a request's intent is combined with them so both hold, its passport rules
//!   are consulted only for kinds the server's do not cover, and `require_passports` can be
//!   switched on per session but not off. A value gets one root passport, and a revoked value
//!   none, so no request can restore what was spent or revoked.

use std::collections::HashMap;
use std::io::Read;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

mod agents;
mod browse;
pub mod console;
mod files;
mod gateway;
mod memory;
mod preview;
mod settings;
mod terminal;
mod workflows;

use cipher_core::agent::{self, Approver, Budget, Decision, Session};
use cipher_core::audit::{Event, Risk};
use cipher_core::model::{Attachment, Image, ModelProvider, IMAGE_TYPES};
use cipher_core::secrets::Custom;
use cipher_core::tool::{Registry, ToolCall, ToolSpec};
use cipher_core::{
    EntityRef, IntentLock, IntentSpec, IssueRefused, PassportPolicy, PassportRule, Purpose, Right,
};
use serde::Deserialize;
use cipher_store::Store;
use serde_json::{json, Value};
use tiny_http::{Header, Method, Request, Response, Server};

/// Request bodies larger than this are refused. A goal is a sentence; a tool call is a path
/// and some text. A megabyte is generous and still bounded.
pub const MAX_BODY: usize = 1024 * 1024;
/// A message may carry attachments, and pictures travel as base64: a turn gets more room.
pub const MAX_MESSAGE_BODY: usize = 24 * 1024 * 1024;
const MAX_ATTACHMENTS: usize = 10;
const MAX_TEXT_ATTACHMENT: usize = 512 * 1024;
const MAX_IMAGE_BYTES: usize = 5 * 1024 * 1024;
#[cfg(test)]
use cipher_core::agent::ATTACHED_MARK;

/// The models the console can switch between. Implemented by whoever starts the server, so
/// this crate never needs to know how a provider is built or where its key is kept.
pub trait Models: Send + Sync {
    /// Every provider, with whether it is ready (a key present, a server running), as JSON.
    fn list(&self) -> Value;
    /// Build `spec` (`groq:llama-3.3-70b-versatile`), or say why it cannot be used here.
    fn build(&self, spec: &str, base: Option<&str>) -> Result<Box<dyn ModelProvider>, String>;
    /// Store a pasted API key where the operating system keeps secrets.
    fn save_key(&self, provider: &str, key: &str) -> Result<(), String>;
    /// Remove a provider's saved key from the operating system credential store.
    fn remove_key(&self, provider: &str) -> Result<bool, String> {
        let _ = provider;
        Err("removing API keys is not available here".into())
    }
    /// The provider a pasted key looks like it belongs to, when that is not `provider`:
    /// `{provider, label}`, or `null`. Shown before saving; never a reason to refuse a key.
    fn key_hint(&self, provider: &str, key: &str) -> Value {
        let _ = (provider, key);
        Value::Null
    }
    /// Paste any key: recognise its provider, store it, pick a model it can use and prove it
    /// answers. `{provider, label, model, spec, millis}`, `{ask: [...]}`, or `{error}`.
    fn connect(&self, key: &str, provider: Option<&str>) -> Value {
        let _ = (key, provider);
        json!({"error": "connecting keys is not available here"})
    }
    /// The models the provider of `spec` offers to its key: `{models: [...]}` or `{error}`.
    fn available(&self, spec: &str, base: Option<&str>) -> Value {
        let _ = (spec, base);
        json!({"error": "listing models is not available here"})
    }
    /// Ask `spec` one fixed question and report whether it really answered: `{connected, model,
    /// reply, millis}` or `{connected: false, error}`. Nothing from any project is sent.
    fn test(&self, spec: &str, base: Option<&str>) -> Value {
        let _ = (spec, base);
        json!({"connected": false, "error": "testing models is not available here"})
    }
}

/// The owner's connected apps (MCP servers). Changes apply to the next session the engine
/// starts with, because a running registry is not rebuilt underneath live sessions.
pub trait Apps: Send + Sync {
    fn list(&self) -> Value;
    fn change(&self, request: &Value) -> Result<Value, String>;
}

/// Everything a running server serves with.
pub struct Harness {
    /// The model at start. The console may swap it ([`Models`]); a run keeps the one it began
    /// with.
    pub provider: Box<dyn ModelProvider>,
    pub registry: Registry,
    pub patterns: Vec<Custom>,
    pub store: Option<Store>,
    pub workspace: PathBuf,
    /// Crew roles for `"crew": true`. Empty means the built-ins.
    pub roles: Vec<cipher_core::crew::Role>,
    pub max_tasks: usize,
    /// The rights every session starts under.
    pub rights: Rights,
    /// Serve the web console at `/` and accept requests from its own page (see [`console`]).
    pub ui: bool,
    /// What `GET /project` reports about how the server was configured (privacy mode, policy
    /// notes). Free-form; set by whoever starts the server.
    pub about: Value,
    /// Where each session's trail and receipts are saved (`.cipher/audit`), if anywhere.
    pub trails: Option<PathBuf>,
    /// The project as the console may browse it, under the tools' own rules. `None`: no file
    /// browser.
    pub files: Option<cipher_tools::Workspace>,
    pub models: Option<Box<dyn Models>>,
    pub apps: Option<Box<dyn Apps>>,
    /// Where the owner's agents are kept (`$CIPHER_HOME/agents`). `None`: no Agent Studio.
    pub agents: Option<PathBuf>,
}

/// Stands in for the provider moved out of [`Harness`] into the server's swappable slot.
struct Moved;

impl ModelProvider for Moved {
    fn name(&self) -> String {
        "unset".into()
    }
    fn is_local(&self) -> bool {
        false
    }
    fn complete(&self, _: &cipher_core::model::ModelRequest) -> Result<cipher_core::model::ModelResponse, cipher_core::model::ModelError> {
        Err(cipher_core::model::ModelError::Unreachable("no model".into()))
    }
}

/// The server's standing rights policy, usually the project's `intent:` and `rights:`.
#[derive(Clone, Debug, Default)]
pub struct Rights {
    pub intent: Option<IntentSpec>,
    pub passports: PassportPolicy,
    pub require_passports: bool,
}

/// The two tokens. Generate them with [`new_token`].
#[derive(Clone)]
pub struct Tokens {
    pub operator: String,
    pub viewer: String,
}

/// 256 random bits, hex-encoded.
pub fn new_token() -> String {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes).expect("the OS random source is available");
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Scope {
    Viewer,
    Operator,
}

/// Equal-length-aware comparison whose running time does not depend on where the inputs
/// first differ, so a token cannot be recovered one byte at a time from response timings.
pub(crate) fn same(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let mut diff = (a.len() ^ b.len()) as u8;
    for i in 0..a.len().max(b.len()) {
        diff |= a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0);
    }
    diff == 0
}

pub(crate) struct State {
    pub(crate) harness: Harness,
    /// The model new runs use. Swapped by `POST /model`; a run holds its own clone.
    provider: std::sync::RwLock<Arc<dyn ModelProvider>>,
    /// Replaced by `POST /tokens/rotate`; the old ones stop working at once.
    pub(crate) tokens: std::sync::RwLock<Tokens>,
    pub(crate) port: u16,
    pub(crate) limits: gateway::Limits,
    pub(crate) metrics: gateway::Metrics,
    /// Files open in the console's editor, each with the vault that holds its secrets.
    pub(crate) edits: files::Edits,
    /// The owner's shells (see [`terminal`]).
    pub(crate) terminals: terminal::Terminals,
    pub(crate) previews: preview::Previews,
    pub(crate) runs: workflows::Runs,
    pub(crate) memories: memory::Memories,
    pub(crate) settings: settings::Settings,
    hosts: Vec<String>,
    /// The console's own origin, the only browser origin ever accepted (UI mode only).
    origins: Vec<String>,
    pub(crate) sessions: Mutex<HashMap<String, Arc<Mutex<Session>>>>,
    pub(crate) live: Mutex<HashMap<String, Arc<console::Live>>>,
    pub(crate) logins: Mutex<Vec<console::Login>>,
}

/// A running server. Dropping it does not stop it; call [`Running::stop`].
pub struct Running {
    pub port: u16,
    server: Arc<Server>,
    state: Arc<State>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Running {
    /// A one-time sign-in link for the web console: good for one browser tab, for ten minutes.
    /// `None` unless the server was started with [`Harness::ui`].
    pub fn login_link(&self) -> Option<String> {
        console::mint_login(&self.state, self.port)
    }

    /// Something that can mint sign-in links from another thread while [`Running::wait`] blocks.
    pub fn links(&self) -> Links {
        Links { state: self.state.clone(), port: self.port }
    }

    pub fn stop(mut self) {
        self.state.terminals.stop_all();
        self.server.unblock();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }

    /// Block until the server stops (for `cipher serve`).
    pub fn wait(mut self) {
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Mints console sign-in links; see [`Running::links`].
#[derive(Clone)]
pub struct Links {
    state: Arc<State>,
    port: u16,
}

impl Links {
    pub fn link(&self) -> Option<String> {
        console::mint_login(&self.state, self.port)
    }
}

/// Start serving on `127.0.0.1:port` (0 picks a free port). Each request is handled on its
/// own thread, so a long agent run does not block reads of other sessions.
pub fn start(port: u16, tokens: Tokens, mut harness: Harness) -> Result<Running, String> {
    let server = Server::http(("127.0.0.1", port)).map_err(|e| e.to_string())?;
    let port = server
        .server_addr()
        .to_ip()
        .map(|a| a.port())
        .ok_or("the listener has no IP address")?;
    let hosts = vec![format!("127.0.0.1:{port}"), format!("localhost:{port}"), format!("[::1]:{port}")];
    let provider: Arc<dyn ModelProvider> = Arc::from(std::mem::replace(&mut harness.provider, Box::new(Moved)));
    let settings = settings::Settings::new(&harness.workspace);
    let limits = gateway::Limits::new(
        settings.get("api.requests_per_minute").as_f64().unwrap_or(1200.0),
        settings.get("api.heavy_per_minute").as_f64().unwrap_or(120.0),
    );
    let state = Arc::new(State {
        provider: std::sync::RwLock::new(provider),
        harness,
        tokens: std::sync::RwLock::new(tokens),
        port,
        limits,
        metrics: gateway::Metrics::new(),
        edits: files::Edits::default(),
        terminals: terminal::Terminals::default(),
        previews: preview::Previews::default(),
        runs: workflows::Runs::default(),
        memories: memory::Memories::default(),
        settings,
        origins: hosts.iter().map(|h| format!("http://{h}")).collect(),
        hosts,
        sessions: Mutex::new(HashMap::new()),
        live: Mutex::new(HashMap::new()),
        logins: Mutex::new(Vec::new()),
    });
    let server = Arc::new(server);
    let accept = server.clone();
    let serving = state.clone();
    let thread = std::thread::spawn(move || {
        for request in accept.incoming_requests() {
            let state = serving.clone();
            std::thread::spawn(move || respond(&state, request));
        }
    });
    Ok(Running { port, server, state, thread: Some(thread) })
}

/// One request, start to finish. Everything passes the same checks in the same order: the
/// door (host, origin), the route table, the token, the route's scope, the rate limits; then
/// the handler; then the standard error model, metrics and the request log.
fn respond(state: &Arc<State>, mut request: Request) {
    let started = std::time::Instant::now();
    let rid = gateway::request_id(header(&request, "X-Request-Id"));
    let raw = request.url().split('?').next().unwrap_or("").trim_end_matches('/').to_string();
    let (path, v1) = gateway::unversion(if raw.is_empty() { "/" } else { &raw });
    let method = request.method().as_str().to_ascii_uppercase();
    let done = |request: Request, reply: (u16, Value), route: &str| {
        let status = reply.0;
        let retry_after = reply.1.get("retry_after").and_then(Value::as_u64);
        let body = gateway::envelope(status, reply.1, &rid, v1, &state.harness.patterns);
        let ms = started.elapsed().as_millis().min(u32::MAX as u128) as u32;
        state.metrics.record(route, status, ms);
        gateway::log(&rid, &method, route, status, ms);
        send_json(request, (status, body), &rid, v1, retry_after);
    };
    if let Err(refused) = door(state, &request) {
        return done(request, refused, "door");
    }
    if state.harness.ui && method == "GET" && !v1 {
        if let Some((body, kind)) = console::asset(&path) {
            return send_asset(request, body, kind);
        }
    }
    // Navigating to the console from anywhere is fine; the page holds nothing. Calling the API
    // from anywhere but the console's own page is not.
    if let Some(site) = header(&request, "Sec-Fetch-Site") {
        if site != "same-origin" && site != "none" {
            return done(request, gateway::coded(403, "cross_site", "cross-site requests are refused"), "door");
        }
    }
    let (route, scope) = match admit(state, &request, &method, &path) {
        Ok(admitted) => admitted,
        Err((reply, key)) => return done(request, reply, key),
    };
    let key = route.key();
    if route.stream && route.path.starts_with("/terminals") {
        let id = path.split('/').nth(2).unwrap_or("").to_string();
        let Some(term) = state.terminals.get(&id) else { return done(request, gateway::coded(404, "not_found", "no such terminal"), &key) };
        let after = header(&request, "Last-Event-ID").and_then(|v| v.parse().ok()).or_else(|| query(&request, "after").and_then(|v| v.parse().ok())).unwrap_or(0);
        state.limits.streams.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        terminal::stream(term, request, after, &rid);
        state.limits.streams.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        state.metrics.record(&key, 200, started.elapsed().as_millis().min(u32::MAX as u128) as u32);
        return;
    }
    if route.stream {
        return stream(state, request, &path, &rid, &key, started);
    }
    if state.limits.in_flight.fetch_add(1, std::sync::atomic::Ordering::SeqCst) >= gateway::MAX_IN_FLIGHT {
        state.limits.in_flight.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        let mut busy = gateway::coded(503, "overloaded", "the engine is handling too many requests; try again in a moment");
        busy.1["retry_after"] = json!(1);
        busy.1["retryable"] = json!(true);
        return done(request, busy, &key);
    }
    let reply = handle(state, &mut request, &path, scope, route);
    state.limits.in_flight.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    done(request, reply, &key)
}

/// The route for a request, and who is calling — or why not.
fn admit(state: &State, request: &Request, method: &str, path: &str) -> Result<(&'static gateway::Route, Option<Scope>), ((u16, Value), &'static str)> {
    let scope = {
        let tokens = state.tokens.read().unwrap();
        match header(request, "Authorization").and_then(|v| v.strip_prefix("Bearer ")) {
            Some(t) if same(t, &tokens.operator) => Some(Scope::Operator),
            Some(t) if same(t, &tokens.viewer) => Some(Scope::Viewer),
            _ => None,
        }
    };
    let unauthenticated = || (gateway::coded(401, "unauthenticated", "a valid bearer token is required"), "auth");
    let route = match gateway::find(method, path) {
        gateway::Lookup::Found(r) if r.path == "/ui/login" && !state.harness.ui => return Err((gateway::coded(404, "route_not_found", "no such endpoint"), "unknown")),
        gateway::Lookup::Found(r) => r,
        // Without a token, nobody learns which routes exist.
        _ if scope.is_none() => return Err(unauthenticated()),
        gateway::Lookup::WrongMethod(allowed) => return Err((gateway::coded(405, "method_not_allowed", format!("{method} is not allowed here; this path takes {}", allowed.join(", "))), "unknown")),
        gateway::Lookup::Unknown => return Err((gateway::coded(404, "route_not_found", "no such endpoint"), "unknown")),
    };
    match (route.access, scope) {
        (gateway::Access::Public, _) => {}
        (_, None) => return Err(unauthenticated()),
        (gateway::Access::Operator, Some(Scope::Viewer)) => return Err((gateway::coded(403, "forbidden", "this token may only read"), "auth")),
        _ => {}
    }
    let who = match scope {
        Some(Scope::Operator) => "operator",
        Some(Scope::Viewer) => "viewer",
        None => "public",
    };
    if let Err(wait) = state.limits.take(who, route.heavy) {
        let mut slow = gateway::coded(429, "rate_limited", format!("too many requests; try again in {wait} s"));
        slow.1["retry_after"] = json!(wait);
        return Err((slow, "limits"));
    }
    Ok((route, scope))
}

/// A live run as server-sent events, on the raw connection so each event leaves at once.
fn stream(state: &Arc<State>, request: Request, path: &str, rid: &str, key: &str, started: std::time::Instant) {
    let id = path.split('/').nth(2).unwrap_or("").to_string();
    let v1 = request.url().starts_with("/api/v1");
    let fail = |request: Request, reply: (u16, Value)| {
        let status = reply.0;
        let retry_after = reply.1.get("retry_after").and_then(Value::as_u64);
        let body = gateway::envelope(status, reply.1, rid, v1, &state.harness.patterns);
        state.metrics.record(key, status, started.elapsed().as_millis() as u32);
        send_json(request, (status, body), rid, v1, retry_after);
    };
    if get(state, &id).is_none() && !state.live.lock().unwrap().contains_key(&id) {
        return fail(request, gateway::coded(404, "not_found", "no such session"));
    }
    if state.limits.streams.fetch_add(1, std::sync::atomic::Ordering::SeqCst) >= gateway::MAX_STREAMS {
        state.limits.streams.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        let mut busy = gateway::coded(503, "too_many_streams", "too many event streams are open; close one and try again");
        busy.1["retry_after"] = json!(2);
        return fail(request, busy);
    }
    let resume = header(&request, "Last-Event-ID")
        .map(str::to_string)
        .or_else(|| request.url().split_once('?').and_then(|(_, q)| q.split('&').find_map(|p| p.strip_prefix("after=").map(str::to_string))));
    console::stream_events(state, request, &id, resume.as_deref(), rid);
    state.limits.streams.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    state.metrics.record(key, 200, started.elapsed().as_millis().min(u32::MAX as u128) as u32);
    gateway::log(rid, "GET", key, 200, started.elapsed().as_millis() as u32);
}

fn send_json(request: Request, (status, body): (u16, Value), rid: &str, v1: bool, retry_after: Option<u64>) {
    let mut response = Response::from_string(body.to_string()).with_status_code(status);
    let retry = retry_after.map(|r| r.to_string());
    let mut headers: Vec<(&str, &str)> = vec![
        ("Content-Type", "application/json"),
        // Nothing here should be cached anywhere, least of all a response with a value in it.
        ("Cache-Control", "no-store"),
        ("X-Content-Type-Options", "nosniff"),
        ("X-Request-Id", rid),
    ];
    if v1 {
        headers.push(("X-API-Version", "1"));
    }
    if let Some(r) = retry.as_deref() {
        headers.push(("Retry-After", r));
    }
    for (k, v) in headers {
        if let Ok(h) = Header::from_bytes(k, v) {
            response.add_header(h);
        }
    }
    let _ = request.respond(response);
}

fn send_asset(request: Request, body: &'static str, kind: &str) {
    let mut response = Response::from_string(body).with_status_code(200);
    for (k, v) in [
        ("Content-Type", kind),
        ("Cache-Control", "no-store"),
        ("X-Content-Type-Options", "nosniff"),
        ("Content-Security-Policy", console::CSP),
        ("X-Frame-Options", "DENY"),
        ("Referrer-Policy", "no-referrer"),
    ] {
        if let Ok(h) = Header::from_bytes(k, v) {
            response.add_header(h);
        }
    }
    let _ = request.respond(response);
}

/// The door: only this machine's own programs (and, for the console, its own page),
/// addressing this server by its real name.
fn door(state: &State, request: &Request) -> Result<(), (u16, Value)> {
    match header(request, "Host") {
        Some(host) if state.hosts.iter().any(|h| h.eq_ignore_ascii_case(host)) => {}
        _ => return Err(error(403, "requests must address this server as 127.0.0.1 or localhost")),
    }
    if let Some(origin) = header(request, "Origin") {
        let own = state.harness.ui && state.origins.iter().any(|o| o.eq_ignore_ascii_case(origin));
        if !own {
            return Err(error(403, "browser requests are not accepted by this API"));
        }
    }
    Ok(())
}

impl State {
    /// The model a new run should use.
    pub(crate) fn provider(&self) -> Arc<dyn ModelProvider> {
        self.provider.read().unwrap().clone()
    }
}

pub(crate) fn error(status: u16, message: impl Into<String>) -> (u16, Value) {
    (status, json!({"error": message.into()}))
}

/// One query-string parameter (no decoding: the values used are numbers and ids).
fn query(request: &Request, key: &str) -> Option<String> {
    request.url().split_once('?').and_then(|(_, q)| q.split('&').find_map(|p| p.strip_prefix(key).and_then(|r| r.strip_prefix('=')).map(str::to_string)))
}

fn header<'a>(request: &'a Request, name: &str) -> Option<&'a str> {
    request
        .headers()
        .iter()
        .find(|h| h.field.as_str().as_str().eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str())
}

/// What the gateway has seen, and what is running now. Counts only: no bodies, no values.
fn metrics(state: &State) -> Value {
    let mut m = state.metrics.snapshot();
    let live = state.live.lock().unwrap();
    m["in_flight"] = json!(state.limits.in_flight.load(std::sync::atomic::Ordering::SeqCst));
    m["streams"] = json!(state.limits.streams.load(std::sync::atomic::Ordering::SeqCst));
    m["sessions_open"] = json!(state.sessions.lock().unwrap().len());
    m["runs_active"] = json!(live.values().filter(|l| l.is_running()).count());
    m["model"] = json!(state.provider().name());
    m["connected_app_tools"] = json!(state.harness.registry.specs().iter().filter(|s| s.operation.starts_with("mcp_")).count());
    m["limits"] = json!({"in_flight": gateway::MAX_IN_FLIGHT, "streams": gateway::MAX_STREAMS, "body_bytes": MAX_BODY, "message_body_bytes": MAX_MESSAGE_BODY});
    m
}

/// Replace one token or both. The old ones stop working with this request; whoever holds the
/// new ones is the only caller from now on. The console signs in again with a fresh link.
fn rotate(state: &State, body: &Value) -> (u16, Value) {
    let which = body.get("scope").and_then(Value::as_str).unwrap_or("both");
    if !matches!(which, "viewer" | "operator" | "both") {
        return gateway::coded(400, "invalid_request", "\"scope\" is viewer, operator or both");
    }
    let mut tokens = state.tokens.write().unwrap();
    let mut out = json!({"rotated": which});
    if which != "operator" {
        tokens.viewer = new_token();
        out["viewer"] = json!(tokens.viewer);
    }
    if which != "viewer" {
        tokens.operator = new_token();
        out["operator"] = json!(tokens.operator);
    }
    (200, out)
}

/// Swap the model new runs use. A run already going keeps the one it started with.
fn switch_model(state: &State, body: &Value) -> (u16, Value) {
    let Some(models) = &state.harness.models else { return error(404, "the model cannot be changed here") };
    let Some(spec) = body.get("spec").and_then(Value::as_str) else { return error(400, "\"spec\" is required") };
    let base = body.get("base").and_then(Value::as_str).filter(|b| !b.trim().is_empty());
    match models.build(spec, base) {
        Ok(provider) => {
            let provider: Arc<dyn ModelProvider> = Arc::from(provider);
            let reply = json!({"current": provider.name(), "local": provider.is_local()});
            *state.provider.write().unwrap() = provider;
            (200, reply)
        }
        Err(e) => error(400, e),
    }
}

fn handle(state: &Arc<State>, request: &mut Request, path: &str, scope: Option<Scope>, route: &gateway::Route) -> (u16, Value) {
    let path = path.to_string();
    let method = request.method().clone();
    if path == "/health" && method == Method::Get {
        return (200, json!({"ok": true}));
    }
    // The console's sign-in is the one call made before the page has a token.
    if state.harness.ui && path == "/ui/login" && method == Method::Post {
        return match read_json(request, MAX_BODY) {
            Ok(body) => console::login(state, &body),
            Err(e) => e,
        };
    }

    // The gateway has already checked the token against the route's scope; this second check
    // inside the arms is a belt to its braces.
    let Some(scope) = scope else { return gateway::coded(401, "unauthenticated", "a valid bearer token is required") };
    let need = |required: Scope| -> Option<(u16, Value)> {
        (scope < required).then(|| gateway::coded(403, "forbidden", "this token may only read"))
    };

    let body = if method == Method::Post {
        // Only a turn (which may carry pictures) gets the larger limit, and only once the
        // token has been checked above.
        let limit = if path.ends_with("/run") || path.ends_with("/live") { MAX_MESSAGE_BODY } else { MAX_BODY };
        match read_json(request, limit) {
            Ok(v) => v,
            Err(e) => return e,
        }
    } else {
        Value::Null
    };
    // One check, from the route's schema, before any handler sees the body.
    if method == Method::Post {
        if let Err(why) = gateway::validate(route, &body) {
            return gateway::coded(400, "invalid_request", why);
        }
    }

    let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    match (&method, parts.as_slice()) {
        (Method::Get, ["sessions"]) => list(state),
        (Method::Post, ["sessions"]) => need(Scope::Operator).unwrap_or_else(|| create(state, &body)),
        (Method::Get, ["sessions", id]) => with_session(state, id, |s| info(id, s)),
        (Method::Delete, ["sessions", id]) => need(Scope::Operator).unwrap_or_else(|| {
            match state.sessions.lock().unwrap().remove(*id) {
                Some(_) => (200, json!({"removed": id})),
                None => error(404, "no such session"),
            }
        }),
        (Method::Post, ["sessions", id, "run"]) => need(Scope::Operator).unwrap_or_else(|| {
            if body.get("interactive").and_then(Value::as_bool).unwrap_or(false) {
                console::start_live(state, id, &body)
            } else {
                with_session_mut(state, id, |s| run(state, id, s, &body))
            }
        }),
        (Method::Post, ["sessions", id, "tool"]) => need(Scope::Operator)
            .unwrap_or_else(|| with_session_mut(state, id, |s| tool(state, id, s, &body))),
        (Method::Get, ["sessions", id, "live"]) => {
            // `?history=1`: also the conversation before this turn, for a page that opens a
            // session mid-run — the run holds the session's lock, so /messages would wait.
            let history = request.url().split_once('?').is_some_and(|(_, q)| q.split('&').any(|p| p == "history=1"));
            need(Scope::Operator).unwrap_or_else(|| console::live_view(state, id, history))
        }
        (Method::Post, ["sessions", id, "approve"]) => {
            need(Scope::Operator).unwrap_or_else(|| console::approve(state, id, &body))
        }
        (Method::Post, ["sessions", id, "cancel"]) => {
            need(Scope::Operator).unwrap_or_else(|| console::cancel(state, id))
        }
        (Method::Post, ["sessions", id, "reveal"]) => need(Scope::Operator)
            .unwrap_or_else(|| with_session_mut(state, id, |s| console::reveal(state, id, s, &body))),
        (Method::Get, ["sessions", id, "messages"]) => {
            need(Scope::Operator).unwrap_or_else(|| with_session(state, id, console::messages))
        }
        (Method::Get, ["project"]) => console::project(state),
        (Method::Post, ["files", "list"]) => match &state.harness.files {
            Some(ws) => browse::list(ws, &body),
            None => error(404, "file browsing is off"),
        },
        (Method::Post, ["files", "read"]) => match &state.harness.files {
            Some(ws) => browse::read(ws, &state.harness.patterns, &body),
            None => error(404, "file browsing is off"),
        },
        (Method::Post, ["files", op @ ("create" | "rename" | "copy" | "delete" | "restore" | "edit" | "save" | "reveal")]) => {
            need(Scope::Operator).unwrap_or_else(|| match &state.harness.files {
                Some(ws) => match *op {
                    "create" => files::create(ws, &body),
                    "rename" => files::rename(ws, &body),
                    "copy" => files::copy(ws, &body),
                    "delete" => files::delete(ws, &body),
                    "restore" => files::restore(ws, &body),
                    "edit" => files::edit(ws, &state.harness.patterns, &state.edits, &body),
                    "save" => files::save(ws, &state.edits, &body),
                    _ => files::reveal(ws, &body),
                },
                None => gateway::coded(404, "not_found", "files are not managed by this engine"),
            })
        }
        (Method::Get, ["files", "index"]) => match &state.harness.files {
            Some(ws) => browse::index(ws),
            None => error(404, "file browsing is off"),
        },
        (Method::Get, ["changes"]) => match &state.harness.files {
            Some(ws) => browse::changes(ws, &state.harness.patterns),
            None => error(404, "file browsing is off"),
        },
        (Method::Get, ["models"]) => {
            let current = state.provider();
            let list = state.harness.models.as_ref().map(|m| m.list()).unwrap_or(Value::Null);
            (200, json!({"current": current.name(), "local": current.is_local(), "providers": list, "switchable": state.harness.models.is_some()}))
        }
        (Method::Post, ["model"]) => need(Scope::Operator).unwrap_or_else(|| switch_model(state, &body)),
        (Method::Post, ["models", "test"]) => need(Scope::Operator).unwrap_or_else(|| match &state.harness.models {
            Some(models) => {
                let Some(spec) = body.get("spec").and_then(Value::as_str) else {
                    return error(400, "\"spec\" is required, e.g. openrouter or groq:llama-3.3-70b-versatile");
                };
                (200, models.test(spec, body.get("base").and_then(Value::as_str)))
            }
            None => error(404, "models are not managed here"),
        }),
        (Method::Post, ["models", "connect"]) => need(Scope::Operator).unwrap_or_else(|| match &state.harness.models {
            Some(models) => {
                let key = body.get("key").and_then(Value::as_str).unwrap_or_default();
                (200, models.connect(key, body.get("provider").and_then(Value::as_str)))
            }
            None => error(404, "models are not managed here"),
        }),
        (Method::Post, ["models", "list"]) => need(Scope::Operator).unwrap_or_else(|| match &state.harness.models {
            Some(models) => {
                let Some(spec) = body.get("spec").and_then(Value::as_str) else {
                    return error(400, "\"spec\" is required, e.g. groq or ollama");
                };
                (200, models.available(spec, body.get("base").and_then(Value::as_str)))
            }
            None => error(404, "models are not managed here"),
        }),
        (Method::Post, ["models", "key", "hint"]) => need(Scope::Operator).unwrap_or_else(|| match &state.harness.models {
            Some(models) => {
                let provider = body.get("provider").and_then(Value::as_str).unwrap_or_default();
                let key = body.get("key").and_then(Value::as_str).unwrap_or_default();
                (200, json!({"suggest": models.key_hint(provider, key)}))
            }
            None => error(404, "models are not managed here"),
        }),
        (Method::Post, ["models", "key"]) => need(Scope::Operator).unwrap_or_else(|| match &state.harness.models {
            Some(models) => {
                let provider = body.get("provider").and_then(Value::as_str).unwrap_or_default();
                let key = body.get("key").and_then(Value::as_str).unwrap_or_default();
                match models.save_key(provider, key) {
                    Ok(()) => (200, json!({"stored": provider})),
                    Err(e) => error(400, e),
                }
            }
            None => error(404, "models are not managed here"),
        }),
        (Method::Post, ["models", "key", "remove"]) => need(Scope::Operator).unwrap_or_else(|| match &state.harness.models {
            Some(models) => {
                let provider = body.get("provider").and_then(Value::as_str).unwrap_or_default();
                match models.remove_key(provider) {
                    Ok(removed) => (200, json!({"provider": provider, "removed": removed})),
                    Err(e) => error(400, e),
                }
            }
            None => error(404, "models are not managed here"),
        }),
        (Method::Get, ["apps"]) => match &state.harness.apps {
            Some(apps) => (200, apps.list()),
            None => (200, json!({"enabled": false})),
        },
        (Method::Post, ["apps"]) => need(Scope::Operator).unwrap_or_else(|| match &state.harness.apps {
            Some(apps) => match apps.change(&body) {
                Ok(v) => (200, v),
                Err(e) => error(400, e),
            },
            None => error(404, "connected apps are not managed here"),
        }),
        (Method::Get, ["saved"]) => console::saved(state),
        (Method::Get, ["openapi.json"]) => (200, gateway::openapi(state.port)),
        (Method::Get, ["settings"]) => state.settings.all(),
        (Method::Post, ["settings"]) => state.settings.set(&body),
        (Method::Get, ["memory"]) => state.memories.list(state),
        (Method::Post, ["memory"]) => state.memories.add(state, &body),
        (Method::Post, ["memory", id]) => state.memories.change(state, id, &body),
        (Method::Delete, ["memory", id]) => state.memories.delete(state, id),
        (Method::Get, ["workflows"]) => workflows::list(state),
        (Method::Get, ["workflows", "templates"]) => workflows::templates(),
        (Method::Post, ["workflows"]) => workflows::save(state, &body),
        (Method::Delete, ["workflows", id]) => workflows::remove(id),
        (Method::Post, ["workflows", id, "run"]) => state.runs.start(state, id, &body),
        (Method::Get, ["workflow-runs"]) => state.runs.list(),
        (Method::Get, ["workflow-runs", id]) => state.runs.get(id),
        (Method::Post, ["workflow-runs", id, "decide"]) => state.runs.decide(id, &body),
        (Method::Post, ["workflow-runs", id, "cancel"]) => state.runs.cancel(state, id),
        (Method::Get, ["previews"]) => state.previews.list(&state.terminals),
        (Method::Post, ["previews"]) => state.previews.start(&state.terminals, &state.harness.workspace, &state.harness.patterns, &body),
        (Method::Get, ["previews", id]) => state.previews.get(&state.terminals, id),
        (Method::Post, ["previews", id, "stop"]) => state.previews.stop(&state.terminals, &state.harness.workspace, id, false),
        (Method::Delete, ["previews", id]) => state.previews.stop(&state.terminals, &state.harness.workspace, id, true),
        (Method::Post, ["previews", id, "screenshot"]) => state.previews.screenshot(&state.terminals, id, &body),
        (Method::Get, ["terminals"]) => state.terminals.list(),
        (Method::Post, ["terminals"]) => {
            let mut body = body.clone();
            if body.get("shell").is_none() {
                body["shell"] = json!(state.settings.get_str("terminal.shell"));
            }
            state.terminals.create(&state.harness.workspace, &state.harness.patterns, &body)
        }
        (Method::Post, ["terminals", id, "input"]) => state.terminals.input(&state.harness.workspace, id, &body),
        (Method::Get, ["terminals", id, "output"]) => {
            let after = query(request, "after").and_then(|v| v.parse().ok()).unwrap_or(0);
            let wait = query(request, "wait").and_then(|v| v.parse().ok()).unwrap_or(0);
            state.terminals.output(id, after, wait)
        }
        (Method::Post, ["terminals", id, "stop"]) => state.terminals.stop(&state.harness.workspace, id),
        (Method::Delete, ["terminals", id]) => state.terminals.close(&state.harness.workspace, id),
        (Method::Get, ["metrics"]) => (200, metrics(state)),
        (Method::Post, ["tokens", "rotate"]) => need(Scope::Operator).unwrap_or_else(|| rotate(state, &body)),
        (Method::Get, ["agents"]) => agents::list(state),
        (Method::Get, ["agents", "templates"]) => agents::templates(state),
        (Method::Post, ["agents"]) => need(Scope::Operator).unwrap_or_else(|| agents::save(state, &body)),
        (Method::Post, ["agents", "test"]) => need(Scope::Operator).unwrap_or_else(|| agents::test(state, &body)),
        (Method::Post, ["agents", "import"]) => need(Scope::Operator).unwrap_or_else(|| agents::import(state, &body)),
        (Method::Post, ["agents", id, "duplicate"]) => need(Scope::Operator).unwrap_or_else(|| agents::duplicate(state, id)),
        (Method::Get, ["agents", id, "versions"]) => agents::versions(state, id),
        (Method::Post, ["agents", id, "restore"]) => need(Scope::Operator).unwrap_or_else(|| agents::restore(state, id, &body)),
        (Method::Get, ["agents", id, "export"]) => agents::export(state, id),
        (Method::Delete, ["agents", id]) => need(Scope::Operator).unwrap_or_else(|| agents::remove(state, id)),
        (Method::Get, ["history"]) => console::history(state, None),
        (Method::Post, ["history", "search"]) => console::history(state, body.get("q").and_then(Value::as_str)),
        (Method::Get, ["history", id, "export"]) => console::history_export(state, id),
        (Method::Post, ["history", id]) => need(Scope::Operator).unwrap_or_else(|| console::history_set(state, id, &body)),
        (Method::Delete, ["history", id]) => need(Scope::Operator).unwrap_or_else(|| console::history_delete(state, id)),
        (Method::Get, ["trails"]) => console::trails(state),
        (Method::Get, ["trails", id]) => console::trail(state, id),
        (Method::Post, ["inspect"]) => need(Scope::Operator).unwrap_or_else(|| console::inspect(&body)),
        (Method::Get, ["sessions", id, "audit"]) => {
            with_session(state, id, |s| (200, json!({"records": s.audit.records()})))
        }
        (Method::Get, ["sessions", id, "privacy"]) => with_session(state, id, privacy),
        (Method::Post, ["sessions", id, "intent"]) => need(Scope::Operator)
            .unwrap_or_else(|| with_session_mut(state, id, |s| seal_intent(state, s, &body))),
        (Method::Post, ["sessions", id, "passports"]) => need(Scope::Operator)
            .unwrap_or_else(|| with_session_mut(state, id, |s| issue(state, s, &body))),
        (Method::Post, ["sessions", id, "revoke"]) => need(Scope::Operator)
            .unwrap_or_else(|| with_session_mut(state, id, |s| revoke(state, id, s, &body))),
        (Method::Get, ["sessions", id, "checkpoints"]) => with_session(state, id, |s| {
            (200, json!({"changes": s.checkpoints.list(), "redoable": s.checkpoints.redoable()}))
        }),
        (Method::Post, ["sessions", id, action @ ("undo" | "redo")]) => need(Scope::Operator).unwrap_or_else(|| {
            with_session_mut(state, id, |s| {
                let root = state.harness.workspace.clone();
                let done = if *action == "undo" { s.checkpoints.undo(&root) } else { s.checkpoints.redo(&root) };
                match done {
                    Ok(change) => {
                        persist(state, id, s);
                        (200, json!({*action: change, "changes": s.checkpoints.list(), "redoable": s.checkpoints.redoable()}))
                    }
                    Err(e) => error(409, e),
                }
            })
        }),
        (Method::Post, ["sessions", id, "rewind"]) => need(Scope::Operator)
            .unwrap_or_else(|| with_session_mut(state, id, |s| rewind(state, id, s, &body))),
        (Method::Post, ["sessions", id, "settings"]) => need(Scope::Operator)
            .unwrap_or_else(|| with_session_mut(state, id, |s| chat_settings(state, id, s, &body))),
        (Method::Post, ["sessions", id, "erase"]) => need(Scope::Operator)
            .unwrap_or_else(|| with_session_mut(state, id, |s| erase(state, id, s, &body))),
        (Method::Get, ["sessions", id, "rights"]) => with_session(state, id, rights),
        // Unreachable for anything in the route table; kept so a route added to the table
        // without a handler fails loudly in the contract tests.
        _ => gateway::coded(501, "not_implemented", "this route is declared but has no handler"),
    }
}

fn read_json(request: &mut Request, limit: usize) -> Result<Value, (u16, Value)> {
    let json_type = header(request, "Content-Type")
        .map(|v| v.split(';').next().unwrap_or("").trim().eq_ignore_ascii_case("application/json"))
        .unwrap_or(false);
    if !json_type {
        return Err(error(415, "request bodies must be application/json"));
    }
    let mut buf = Vec::new();
    let read = request
        .as_reader()
        .take(limit as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| error(400, e.to_string()))?;
    if read > limit {
        return Err(error(413, format!("request bodies are limited to {limit} bytes")));
    }
    if buf.is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_slice(&buf).map_err(|e| error(400, format!("invalid JSON: {e}")))
}

pub(crate) fn get(state: &State, id: &str) -> Option<Arc<Mutex<Session>>> {
    state.sessions.lock().unwrap().get(id).cloned()
}

/// Read access waits for a running turn to finish; it never sees a half-updated session.
fn with_session(state: &State, id: &str, f: impl FnOnce(&Session) -> (u16, Value)) -> (u16, Value) {
    match get(state, id) {
        Some(s) => f(&s.lock().unwrap()),
        None => error(404, "no such session"),
    }
}

/// Write access refuses rather than queues: two turns interleaved on one conversation would
/// produce a transcript neither caller asked for.
fn with_session_mut(
    state: &State,
    id: &str,
    f: impl FnOnce(&mut Session) -> (u16, Value),
) -> (u16, Value) {
    let Some(s) = get(state, id) else { return error(404, "no such session") };
    let result = match s.try_lock() {
        Ok(mut session) => f(&mut session),
        Err(_) => error(409, "this session is already running a turn"),
    };
    result
}

fn session_id() -> String {
    let mut b = [0u8; 4];
    let _ = getrandom::getrandom(&mut b);
    let secs = cipher_core::capability::now();
    format!("api-{secs}-{}", b.iter().map(|x| format!("{x:02x}")).collect::<String>())
}

/// Nothing on this side is watching a terminal, so the floor for asking is raised: any tool
/// that can change the project or run a command has to be named in `approve` before the agent
/// may use it. Without this, `approve: []` would still permit a file write, which is not what
/// an empty list means to anyone who sends one.
const UNATTENDED_FLOOR: Risk = Risk::Medium;

pub(crate) fn create(state: &State, body: &Value) -> (u16, Value) {
    let mut session = Session::new();
    session.confirm_from = Some(UNATTENDED_FLOOR);
    // A conversation or work in the project; a resumed session keeps what it was.
    if body.get("kind").and_then(Value::as_str) == Some("chat") {
        session.info.kind = "chat".into();
    }
    if let Some(agent) = body.get("agent").and_then(Value::as_str) {
        if let Err(e) = bind_agent(state, &mut session, Some(agent)) {
            return e;
        }
    } else if body.get("resume").is_none() {
        // The owner's default agent for this kind of session, if it still fits. A default that
        // no longer exists or is off is skipped, not an error: the session starts plain.
        let key = if session.info.kind() == "chat" { "agents.default_chat" } else { "agents.default_lab" };
        let default = state.settings.get_str(key);
        if !default.is_empty() {
            let _ = bind_agent(state, &mut session, Some(&default));
        }
    }
    if session.info.kind() == "chat" && body.get("resume").is_none() && state.settings.get_bool("chat.project_context") {
        session.info.context = "project".into();
    }
    let mut id = session_id();
    if let Some(which) = body.get("resume").and_then(Value::as_str) {
        let Some(store) = &state.harness.store else {
            return error(409, "sessions are not saved on this server; nothing to resume");
        };
        let target = if which == "latest" {
            match store.latest() {
                Some(h) => h.id,
                None => return error(404, "no saved sessions"),
            }
        } else {
            which.to_string()
        };
        if state.sessions.lock().unwrap().contains_key(&target) {
            return error(409, "that session is already open on this server");
        }
        match store.load(&target) {
            Ok(loaded) => {
                session.vault = loaded.vault;
                session.messages = loaded.messages;
                session.passports.restore_revoked(loaded.revoked);
                if let Err(e) = session.passports.restore(loaded.passports) {
                    return error(500, format!("the saved rights passports could not be restored: {e}"));
                }
                session.checkpoints = loaded.checkpoints;
                session.info = loaded.info;
                // Continue the saved trail, or the next save would replace it with a shorter one.
                if let Some(dir) = &state.harness.trails {
                    let records = cipher_store::trail::load(dir, &target);
                    if !records.is_empty() {
                        session.audit = cipher_core::Audit::restore(records);
                    }
                }
                id = target;
            }
            Err(e) => return error(409, e.to_string()),
        }
    }
    session.patterns = state.harness.patterns.clone();

    // Rights: the server's first, the request's only where they add a restriction.
    let template = &state.harness.rights;
    session.passport_policy = template.passports.clone();
    if let Some(rules) = body.get("passports") {
        let rules: Vec<PassportRule> = match serde_json::from_value(rules.clone()) {
            Ok(r) => r,
            Err(e) => return error(400, format!("passports: {e}")),
        };
        if let Err(e) = check_tools(state, rules.iter().flat_map(|r| r.act.iter())) {
            return error(400, format!("passports: {e}"));
        }
        if let Err(e) = session.passport_policy.extend(rules) {
            return error(400, format!("passports: {e}"));
        }
    }
    session.require_passports = template.require_passports
        || body.get("require_passports").and_then(Value::as_bool).unwrap_or(false);
    let requested = match body.get("intent").map(|v| serde_json::from_value::<IntentSpec>(v.clone())) {
        None => None,
        Some(Ok(spec)) => Some(spec),
        Some(Err(e)) => return error(400, format!("intent: {e}")),
    };
    if template.intent.is_some() || requested.is_some() {
        match seal(state, requested.unwrap_or_default()) {
            Ok(lock) => {
                let _ = session.lock_intent(lock);
            }
            Err(e) => return e,
        }
    }
    let info = info(&id, &session).1;
    state.sessions.lock().unwrap().insert(id, Arc::new(Mutex::new(session)));
    (201, info)
}

fn info(id: &str, session: &Session) -> (u16, Value) {
    // The first thing asked, as the model saw it — references, never a value.
    let title = session.messages.iter().find_map(|m| match m {
        cipher_core::model::Message::User { content, .. } => Some(shown_words(content).chars().take(80).collect::<String>()),
        _ => None,
    });
    (
        200,
        json!({
            "id": id,
            "title": title,
            "messages": session.messages.len(),
            "protected_values": session.vault.len(),
            "privacy": session.audit.summary(),
            "intent": session.intent.as_ref().map(|l| json!({"purpose": l.purpose(), "fingerprint": l.fingerprint()})),
            "kind": session.info.kind(),
            "name": session.info.title,
            "pinned": session.info.pinned,
            "instructions": session.info.instructions,
            "context": session.info.context,
            "agent": session.info.agent,
        }),
    )
}

/// The tools a chat may use: none, or with project context the ones that only read files
/// here (not connected apps). Narrows what the session already allows, never widens it.
pub(crate) fn chat_tools(state: &State, session: &Session) -> Option<Vec<String>> {
    if session.info.kind() != "chat" {
        return None;
    }
    let readers: Vec<String> = if session.info.context == "project" {
        state.harness.registry.specs().into_iter().filter(|s| s.operation == "read").map(|s| s.name).collect()
    } else {
        Vec::new()
    };
    Some(readers.into_iter().filter(|n| session.tools.as_ref().map_or(true, |a| a.contains(n))).collect())
}

/// Take a conversation back to just before the owner's `before`-th message (counting from 0),
/// for editing a message or asking again. Chats only: in a project, file changes cannot be
/// rewound with the words that caused them.
fn rewind(state: &State, id: &str, session: &mut Session, body: &Value) -> (u16, Value) {
    if session.info.kind() != "chat" {
        return error(409, "only a conversation can be rewound; in a project, undo file changes instead");
    }
    let Some(before) = body.get("before").and_then(Value::as_u64) else {
        return error(400, "\"before\" is the number of the owner's message to go back to");
    };
    let mut seen = 0u64;
    let Some(at) = session.messages.iter().position(|m| {
        let hit = matches!(m, cipher_core::model::Message::User { .. }) && seen == before;
        if matches!(m, cipher_core::model::Message::User { .. }) {
            seen += 1;
        }
        hit
    }) else {
        return error(404, "there is no such message");
    };
    let removed = session.messages.len() - at;
    session.messages.truncate(at);
    persist(state, id, session);
    (200, json!({"removed": removed, "messages": session.messages.len()}))
}

/// Make a session run as a saved agent (or as none). The agent must exist, be enabled, and be
/// meant for this kind of session.
fn bind_agent(state: &State, session: &mut Session, agent: Option<&str>) -> Result<(), (u16, Value)> {
    let Some(id) = agent.filter(|a| !a.is_empty()) else {
        session.info.agent = None;
        return Ok(());
    };
    let Some(p) = agents::resolve(state, id) else { return Err(error(404, format!("no agent '{id}'"))) };
    if !p.enabled {
        return Err(error(409, format!("{} is turned off in Agent Studio", p.name)));
    }
    if !p.spaces.iter().any(|s| s == session.info.kind()) {
        return Err(error(409, format!("{} is not set up for {}", p.name, if session.info.kind() == "chat" { "Chat" } else { "Lab" })));
    }
    session.info.agent = Some(p.id);
    Ok(())
}

/// Session settings: instructions, project context (chats) and the agent it runs as.
fn chat_settings(state: &State, id: &str, session: &mut Session, body: &Value) -> (u16, Value) {
    if let Some(v) = body.get("agent") {
        if let Err(e) = bind_agent(state, session, v.as_str()) {
            return e;
        }
    }
    if let Some(v) = body.get("instructions") {
        match v {
            Value::Null => session.info.instructions = None,
            Value::String(t) if t.len() <= 8000 => session.info.instructions = (!t.trim().is_empty()).then(|| t.clone()),
            Value::String(_) => return error(400, "instructions are at most 8000 characters"),
            _ => return error(400, "\"instructions\" is a string or null"),
        }
    }
    if let Some(v) = body.get("context").and_then(Value::as_str) {
        if !matches!(v, "" | "none" | "project") {
            return error(400, "\"context\" is \"none\" or \"project\"");
        }
        session.info.context = if v == "project" { "project".into() } else { String::new() };
    }
    if !session.messages.is_empty() {
        persist(state, id, session);
    }
    info(id, session)
}

fn list(state: &State) -> (u16, Value) {
    let sessions = state.sessions.lock().unwrap();
    let mut out: Vec<Value> = sessions
        .iter()
        .map(|(id, s)| match s.try_lock() {
            Ok(s) => info(id, &s).1,
            Err(_) => json!({"id": id, "busy": true, "title": console::live_title(state, id)}),
        })
        .collect();
    out.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
    (200, json!({"sessions": out}))
}

/// Approves exactly the tools the request named, and nothing else.
pub(crate) struct Named(pub(crate) Vec<String>);
impl Approver for Named {
    fn approve(&self, _call: &ToolCall, spec: &ToolSpec) -> Decision {
        if self.0.iter().any(|n| n == &spec.name) {
            Decision::Once
        } else {
            Decision::Deny
        }
    }
}

pub(crate) fn approve_list(body: &Value) -> Vec<String> {
    body.get("approve")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
        .unwrap_or_default()
}

fn approver(body: &Value) -> Named {
    Named(approve_list(body))
}

fn rehydrate(body: &Value) -> bool {
    body.get("rehydrate").and_then(Value::as_bool).unwrap_or(false)
}

fn step_json(step: &agent::Step, session: &mut Session, real: bool) -> Value {
    let observed = if real {
        cipher_core::output::rehydrate_for(
            &step.observed,
            &session.vault,
            &mut session.audit,
            "API caller",
        )
    } else {
        step.observed.clone()
    };
    json!({
        "tool": step.tool,
        "arguments": step.arguments,
        "permitted": step.permitted,
        "ok": step.ok,
        "denial_reason": step.denial_reason,
        "observed": observed,
        "injection_signals": step.injection_signals,
    })
}

/// A step exactly as the model saw it, for a live view: no session, so no re-hydration.
pub(crate) fn step_json_protected(step: &agent::Step) -> Value {
    json!({
        "tool": step.tool,
        "arguments": step.arguments,
        "permitted": step.permitted,
        "ok": step.ok,
        "denial_reason": step.denial_reason,
        "observed": step.observed,
        "injection_signals": step.injection_signals,
    })
}

pub(crate) fn goal_of(body: &Value) -> Option<&str> {
    body.get("goal").and_then(Value::as_str).filter(|g| !g.trim().is_empty())
}

/// The owner's words in a message, without the attached files' protected text.
pub(crate) fn shown_words(content: &str) -> &str {
    agent::owner_words(content)
}

/// The goal of a turn and what came with it. A message may be attachments alone.
pub(crate) fn turn_of(state: &State, body: &Value) -> Result<(String, Vec<Attachment>), (u16, Value)> {
    let attachments = attachments_of(body, state.provider().is_local(), &state.provider().name()).map_err(|e| error(400, e))?;
    match goal_of(body) {
        Some(goal) => Ok((goal.to_string(), attachments)),
        None if !attachments.is_empty() => Ok(("Look at what I attached.".to_string(), attachments)),
        None => Err(error(400, "a non-empty \"goal\" is required")),
    }
}

/// `"attachments": [{"name", "type": "text", "text"} | {"name", "type": "image", "mime", "data"}]`.
///
/// Pictures cannot be read for secrets, so one bound for a model off this machine needs the
/// owner's explicit `"send_images": true`, which the console sets only after asking.
pub(crate) fn attachments_of(body: &Value, local: bool, model: &str) -> Result<Vec<Attachment>, String> {
    let Some(list) = body.get("attachments").filter(|v| !v.is_null()) else { return Ok(Vec::new()) };
    let list = list.as_array().ok_or("\"attachments\" must be a list")?;
    if list.len() > MAX_ATTACHMENTS {
        return Err(format!("at most {MAX_ATTACHMENTS} attachments per message"));
    }
    let mut out = Vec::new();
    for a in list {
        let name: String = a.get("name").and_then(Value::as_str).unwrap_or("attachment").chars().filter(|c| !c.is_control()).take(120).collect();
        match a.get("type").and_then(Value::as_str) {
            Some("text") => {
                let text = a.get("text").and_then(Value::as_str).ok_or_else(|| format!("{name}: no text"))?;
                if text.len() > MAX_TEXT_ATTACHMENT {
                    return Err(format!("{name} is over {} KB; attach a smaller file or mention it with @ instead", MAX_TEXT_ATTACHMENT / 1024));
                }
                out.push(Attachment::Text { name, text: text.to_string() });
            }
            Some("image") => {
                let mime = a.get("mime").and_then(Value::as_str).unwrap_or("");
                if !IMAGE_TYPES.contains(&mime) {
                    return Err(format!("{name}: pictures must be PNG, JPEG, WebP or GIF"));
                }
                let data = a.get("data").and_then(Value::as_str).unwrap_or("");
                let data = data.rsplit_once("base64,").map_or(data, |(_, d)| d);
                let base64 = data.len() % 4 == 0 && data.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='));
                if data.is_empty() || !base64 {
                    return Err(format!("{name}: the picture is not valid base64"));
                }
                let image = Image { name, mime: mime.to_string(), data: data.to_string() };
                if image.bytes() > MAX_IMAGE_BYTES {
                    return Err(format!("{} is over {} MB", image.name, MAX_IMAGE_BYTES / (1024 * 1024)));
                }
                out.push(Attachment::Image(image));
            }
            _ => return Err(format!("{name}: an attachment is \"text\" or \"image\"")),
        }
    }
    let pictures = out.iter().any(|a| matches!(a, Attachment::Image(_)));
    if pictures && !local && body.get("send_images").and_then(Value::as_bool) != Some(true) {
        return Err(format!(
            "pictures go to {model} as they are: CIPHER cannot find secrets in an image. Confirm sending them (\"send_images\": true)"
        ));
    }
    Ok(out)
}

/// Save what a session has become: sealed to the store, and its trail with receipts.
pub(crate) fn persist(state: &State, id: &str, session: &mut Session) {
    if let Some(store) = &state.harness.store {
        if let Err(e) = store.save_session(id, &state.provider().name(), session) {
            session.audit.record(Event::ExposureDenied { target: "session store".into(), reason: e.to_string() });
        }
    }
    if let Some(dir) = &state.harness.trails {
        let _ = cipher_store::trail::save(dir, id, &session.audit);
    }
}

fn run(state: &State, id: &str, session: &mut Session, body: &Value) -> (u16, Value) {
    let (goal, attachments) = match turn_of(state, body) {
        Ok(t) => t,
        Err(e) => return e,
    };
    session.attachments = attachments;
    (200, run_turn(state, id, session, &goal, body, &approver(body)))
}

/// One goal, start to finish, with whichever approver the caller brings: the request's named
/// list for the API, the person at the console for a live run.
pub(crate) fn run_turn(
    state: &State,
    id: &str,
    session: &mut Session,
    goal: &str,
    body: &Value,
    approver: &dyn Approver,
) -> Value {
    let provider = state.provider();
    // Power mode as the owner set it in the composer; absent, it follows the model's size.
    session.power = body.get("power").and_then(Value::as_bool);
    // A chat runs with no tools, or read-only ones with project context, and never as a crew.
    let chat = chat_tools(state, session);
    let saved_tools = session.tools.clone();
    if let Some(allowed) = chat.clone() {
        session.tools = Some(allowed);
    }
    // A saved agent narrows further (never widens), brings its prompt, its model and its limits.
    let profile = match session.info.agent.clone() {
        None => None,
        Some(aid) => match agents::resolve(state, &aid) {
            Some(p) if p.enabled => Some(p),
            Some(p) => { session.tools = saved_tools; return json!({"error": format!("{} is turned off in Agent Studio", p.name), "stopped": "error"}); }
            None => { session.tools = saved_tools; return json!({"error": format!("the agent '{aid}' no longer exists; choose another"), "stopped": "error"}); }
        },
    };
    // What the owner approved CIPHER to remember here, for this turn only.
    session.memory = state.memories.for_turn(state, session.info.kind(), session.info.agent.as_deref());
    let mut model_note = None;
    let mut budget = Budget::default();
    let provider = if let Some(p) = &profile {
        let names = p.tool_names(&state.harness.registry.specs());
        session.tools = Some(match session.tools.take() {
            Some(current) => current.into_iter().filter(|n| names.contains(n)).collect(),
            None => names,
        });
        session.persona = Some(p.prompt());
        if p.max_steps > 0 {
            budget.steps = p.max_steps;
        }
        let (provider, note) = agents::model_for(state, p);
        model_note = note;
        provider
    } else {
        provider
    };
    let crew = chat.is_none() && body.get("crew").and_then(Value::as_bool).unwrap_or(false);
    let go = |p: &dyn ModelProvider, session: &mut Session| {
        if crew {
            cipher_core::crew::run_with_roles(goal, p, &state.harness.registry, approver, session, &state.harness.workspace, budget,
                state.harness.roles.clone(), state.harness.max_tasks)
        } else {
            agent::run(goal, p, &state.harness.registry, approver, session, &state.harness.workspace, budget)
        }
    };
    let messages_before = session.messages.len();
    let attachments = session.attachments.clone();
    let mut provider = provider;
    let mut outcome = go(&*provider, session);
    // Routing: if the model failed before anything ran, the owner's policy may name another to
    // try. A refusal by the leak check is not a failure to route around: it is CIPHER saying no.
    let mut routing = None;
    let policy = state.settings.get_str("routing.fallback_policy");
    if policy != "off"
        && outcome.stopped == cipher_core::audit::StopReason::ModelError
        && outcome.steps.is_empty()
        && !outcome.reply_protected.starts_with("Refused")
    {
        let failed = provider.name();
        let reason = outcome.reply_protected.chars().take(200).collect::<String>();
        let mut tried = Vec::new();
        for spec in state.settings.get("routing.fallback_models").as_array().cloned().unwrap_or_default().iter().filter_map(Value::as_str) {
            if spec.replacen(':', "/", 1) == provider.name() {
                continue;
            }
            let Some(next) = state.harness.models.as_ref().and_then(|m| m.build(spec, None).ok()) else {
                tried.push(format!("{spec}: not available here"));
                continue;
            };
            if policy == "same_privacy" && next.is_local() != provider.is_local() {
                tried.push(format!("{spec}: runs {} — not allowed by the same_privacy policy", if next.is_local() { "on this computer" } else { "in the cloud" }));
                continue;
            }
            session.messages.truncate(messages_before);
            session.attachments = attachments.clone();
            let next: Arc<dyn ModelProvider> = Arc::from(next);
            outcome = go(&*next, session);
            let worked = outcome.stopped != cipher_core::audit::StopReason::ModelError;
            tried.push(format!("{spec}: {}", if worked { "answered" } else { "failed too" }));
            provider = next;
            if worked {
                break;
            }
        }
        routing = Some(json!({"from": failed, "to": provider.name(), "policy": policy, "reason": reason, "tried": tried}));
    }
    session.tools = saved_tools;
    session.persona = None;
    session.memory = None;
    persist(state, id, session);
    if outcome.stopped == cipher_core::audit::StopReason::Done && state.settings.get_bool("memory.suggestions") {
        state.memories.suggest_from(state, id, goal);
    }
    let real = rehydrate(body);
    let steps: Vec<Value> = outcome.steps.iter().map(|s| step_json(s, session, real)).collect();
    let reply = if real {
        cipher_core::output::rehydrate_for(
            &outcome.reply_protected,
            &session.vault,
            &mut session.audit,
            "API caller",
        )
    } else {
        outcome.reply_protected.clone()
    };
    json!({
        "reply": reply,
        "rehydrated": real,
        "stopped": outcome.stopped,
        "steps": steps,
        "privacy": session.audit.summary(),
        "agent": profile.as_ref().map(|p| json!({"id": p.id, "name": p.name})),
        "model": provider.name(),
        "model_note": model_note,
        "routing": routing,
    })
}

fn tool(state: &State, id: &str, session: &mut Session, body: &Value) -> (u16, Value) {
    let Some(name) = body.get("tool").and_then(Value::as_str) else {
        return error(400, "\"tool\" is required");
    };
    let call = ToolCall::new(name, body.get("arguments").cloned().unwrap_or(json!({})));
    let step = agent::call_tool(
        &call,
        &state.harness.registry,
        &approver(body),
        session,
        &state.harness.workspace,
    );
    let shown = step_json(&step, session, rehydrate(body));
    persist(state, id, session);
    (200, shown)
}

/// Every name must be a tool this server has. A program asking for rights over a tool that is
/// not there has a typo in it, and a typo in `forbid` is a protection that is silently absent.
fn check_tools<'a>(state: &State, names: impl Iterator<Item = &'a String>) -> Result<(), String> {
    let known = state.harness.registry.names();
    let mut unknown: Vec<&str> = names.filter(|n| !known.contains(n)).map(String::as_str).collect();
    unknown.sort();
    unknown.dedup();
    if unknown.is_empty() {
        Ok(())
    } else {
        Err(format!("not tools on this server: {}", unknown.join(", ")))
    }
}

/// Combine a request's intent with the server's and seal it. Unknown tool names are refused
/// when the request introduced them; the server's own were reported when it started.
fn seal(state: &State, requested: IntentSpec) -> Result<IntentLock, (u16, Value)> {
    let names: Vec<String> = requested
        .allow
        .iter()
        .flatten()
        .chain(requested.forbid.iter())
        .chain(requested.pin.iter().map(|p| &p.tool))
        .cloned()
        .collect();
    check_tools(state, names.iter()).map_err(|e| error(400, format!("intent: {e}")))?;
    let spec = state
        .harness
        .rights
        .intent
        .clone()
        .unwrap_or_default()
        .narrow(requested)
        .map_err(|e| error(400, format!("intent: {e}")))?;
    let (lock, _) = spec
        .seal(&state.harness.registry.names())
        .map_err(|e| error(400, format!("intent: {e}")))?;
    Ok(lock)
}

fn seal_intent(state: &State, session: &mut Session, body: &Value) -> (u16, Value) {
    if session.intent.is_some() {
        return error(409, "this session's intent is already sealed");
    }
    let requested: IntentSpec = match serde_json::from_value(body.clone()) {
        Ok(s) => s,
        Err(e) => return error(400, format!("intent: {e}")),
    };
    match seal(state, requested) {
        Ok(lock) => {
            let shown = json!({"purpose": lock.purpose(), "fingerprint": lock.fingerprint()});
            let _ = session.lock_intent(lock);
            (201, shown)
        }
        Err(e) => e,
    }
}

/// A passport for one value the session already holds.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IssueBody {
    reference: EntityRef,
    purposes: Vec<Purpose>,
    act: Vec<String>,
    ttl_secs: Option<u64>,
    acts: Option<u32>,
    /// A consent or contract reference to record on the passport.
    basis: Option<String>,
}

fn issue(state: &State, session: &mut Session, body: &Value) -> (u16, Value) {
    let request: IssueBody = match serde_json::from_value(body.clone()) {
        Ok(r) => r,
        Err(e) => return error(400, e.to_string()),
    };
    let Some(kind) = session.vault.resolve(&request.reference).map(|v| v.kind.clone()) else {
        return error(404, "no such value in this session");
    };
    if let Err(e) = check_tools(state, request.act.iter()) {
        return error(400, e);
    }
    let rule = PassportRule {
        kinds: vec![kind],
        purposes: request.purposes,
        act: request.act,
        ttl_secs: request.ttl_secs.unwrap_or(cipher_core::capability::DEFAULT_TTL_SECS),
        acts: request.acts.unwrap_or(1),
        basis: request.basis,
    };
    // Validated by the same rules a project file is.
    if let Err(e) = PassportPolicy::new(vec![rule.clone()]) {
        return error(400, e);
    }
    match session.issue_passport(request.reference.clone(), rule.spec()) {
        Ok(id) => (201, json!({"reference": request.reference, "passport": id})),
        Err(refused @ (IssueRefused::AlreadyIssued | IssueRefused::Revoked)) => {
            error(409, refused.to_string())
        }
    }
}

/// The right to erasure: forget a value entirely. Saved at once, like a revocation, so the
/// sealed copy on disk no longer holds it either.
fn erase(state: &State, id: &str, session: &mut Session, body: &Value) -> (u16, Value) {
    let Some(reference) = body.get("reference").and_then(Value::as_str).map(|r| EntityRef(r.into())) else {
        return error(400, "\"reference\" is required");
    };
    if !session.erase(&reference) {
        return error(404, "no such value in this session");
    }
    if let Some(store) = &state.harness.store {
        if let Err(e) = store.save_session(id, &state.provider().name(), session) {
            return error(500, format!("erased in memory, but could not re-seal the saved session: {e}"));
        }
    }
    if let Some(dir) = &state.harness.trails {
        let _ = cipher_store::trail::save(dir, id, &session.audit);
    }
    (200, json!({"erased": reference}))
}

fn revoke(state: &State, id: &str, session: &mut Session, body: &Value) -> (u16, Value) {
    let Some(reference) = body.get("reference").and_then(Value::as_str).map(|r| EntityRef(r.into())) else {
        return error(400, "\"reference\" is required");
    };
    if session.vault.resolve(&reference).is_none() {
        return error(404, "no such value in this session");
    }
    let live = session.revoke(&reference);
    // Saved at once: a revocation that only lived in memory would be undone by a restart.
    if let Some(store) = &state.harness.store {
        if let Err(e) = store.save_session(id, &state.provider().name(), session) {
            return error(500, format!("revoked in memory, but could not save the session: {e}"));
        }
    }
    if let Some(dir) = &state.harness.trails {
        let _ = cipher_store::trail::save(dir, id, &session.audit);
    }
    (200, json!({"reference": reference, "revoked_passports": live}))
}

fn rights(session: &Session) -> (u16, Value) {
    let intent = session.intent.as_ref().map(|l| {
        json!({
            "purpose": l.purpose(),
            "fingerprint": l.fingerprint(),
            // Forbidden beats allowed, so report what can actually run.
            "allow": l.allowed().filter(|t| !l.forbidden().any(|f| f == *t)).collect::<Vec<_>>(),
            "forbid": l.forbidden().collect::<Vec<_>>(),
            "bound": l.bound().map(|b| b.collect::<Vec<_>>()),
            "pinned": l.pins().map(|(tool, argument, r)| json!({"tool": tool, "argument": argument, "ref": r})).collect::<Vec<_>>(),
        })
    });
    let mut passports = serde_json::Map::new();
    for p in session.passports.iter() {
        let act: Vec<&str> = p
            .rights
            .get(&Right::Act)
            .map(|t| t.iter().map(|x| x.trim_start_matches("tool:")).collect())
            .unwrap_or_default();
        let entry = json!({
            "id": p.id,
            "parent": p.parent,
            "status": session.passports.status(p.id),
            "act": act,
            "purposes": p.purposes,
            "acts": p.acts,
            "max_acts": p.max_acts,
            "expires_at": p.expires_at,
        });
        passports
            .entry(p.reference.0.clone())
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .map(|a| a.push(entry));
    }
    (
        200,
        json!({
            "intent": intent,
            "require_passports": session.require_passports,
            "rules": session.passport_policy.rules(),
            "revoked": session.passports.revoked_references(),
            "passports": passports,
        }),
    )
}

fn privacy(session: &Session) -> (u16, Value) {
    let mut refs: Vec<String> = session
        .audit
        .records()
        .iter()
        .filter_map(|r| r.event.reference().map(|x| x.0.clone()))
        .collect();
    refs.sort();
    refs.dedup();
    let traces: serde_json::Map<String, Value> = refs
        .iter()
        .map(|r| {
            let trace = session.audit.trace(&cipher_core::EntityRef(r.clone()));
            (r.clone(), json!(trace))
        })
        .collect();
    (200, json!({"summary": session.audit.summary(), "traces": traces}))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PNG: &str = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=";

    #[test]
    fn a_picture_for_a_cloud_model_needs_the_owners_yes() {
        let body = json!({"attachments": [{"type": "image", "name": "s.png", "mime": "image/png", "data": PNG}]});
        let refused = attachments_of(&body, false, "gemini:x").unwrap_err();
        assert!(refused.contains("cannot find secrets in an image"), "{refused}");
        // On this machine there is no one else to see it.
        assert_eq!(attachments_of(&body, true, "ollama:x").unwrap().len(), 1);
        let mut yes = body.clone();
        yes["send_images"] = json!(true);
        assert_eq!(attachments_of(&yes, false, "gemini:x").unwrap().len(), 1);
    }

    #[test]
    fn attachments_are_checked_before_anything_runs() {
        let one = |a: Value| attachments_of(&json!({"attachments": [a], "send_images": true}), false, "m");
        assert!(one(json!({"type": "image", "name": "a.svg", "mime": "image/svg+xml", "data": PNG})).is_err(), "SVG is script, not a picture");
        assert!(one(json!({"type": "image", "name": "a.png", "mime": "image/png", "data": "not base64!"})).is_err());
        assert!(one(json!({"type": "text", "name": "big.txt", "text": "a".repeat(MAX_TEXT_ATTACHMENT + 1)})).is_err());
        assert!(one(json!({"type": "pdf", "name": "a.pdf"})).is_err());
        // A data: URL prefix from the browser is accepted and dropped.
        let Attachment::Image(i) = &one(json!({"type": "image", "name": "a.png", "mime": "image/png", "data": format!("data:image/png;base64,{PNG}")})).unwrap()[0] else { panic!() };
        assert_eq!(i.data, PNG);
        // Control characters cannot hide in a name shown in the audit trail.
        let Attachment::Text { name, .. } = &one(json!({"type": "text", "name": "a\u{202e}\nb.txt", "text": "x"})).unwrap()[0] else { panic!() };
        assert!(!name.contains('\n'));
        let many: Vec<Value> = (0..=MAX_ATTACHMENTS).map(|i| json!({"type": "text", "name": format!("{i}.txt"), "text": "x"})).collect();
        assert!(attachments_of(&json!({"attachments": many}), false, "m").is_err());
    }

    #[test]
    fn the_transcript_shows_the_owners_words_not_the_attached_text() {
        let content = format!("what does it set?{ATTACHED_MARK}config.py\">...</untrusted-data>");
        assert_eq!(shown_words(&content), "what does it set?");
        assert_eq!(shown_words("plain"), "plain");
    }

    #[test]
    fn token_comparison_is_exact() {
        assert!(same("abc", "abc"));
        assert!(!same("abc", "abd"));
        assert!(!same("abc", "abcd"));
        assert!(!same("", "a"));
    }

    #[test]
    fn tokens_are_long_and_distinct() {
        let (a, b) = (new_token(), new_token());
        assert_eq!(a.len(), 64);
        assert_ne!(a, b);
    }
}
