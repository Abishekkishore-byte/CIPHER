//! The gateway: every route the engine serves, in one table, and what happens to every request
//! on its way in and out.
//!
//! The table is the contract. The gateway looks a request up in it *before* any handler runs:
//! an unknown path is refused, a known path with the wrong method is refused, and a token whose
//! scope is below the route's is refused — so a handler cannot forget an authorization check,
//! and the published OpenAPI document (generated from this same table) cannot describe a route
//! differently from how it is enforced.
//!
//! Every response carries an `X-Request-Id` (the caller's, if it sent a sane one). Errors follow
//! one model — code, category, retryable, request id — with private paths and anything that
//! looks secret scrubbed from the message. Requests are rate-limited per token, heavy ones
//! (anything that calls a model or runs a tool) more tightly, and the number in flight is
//! capped so a burst cannot starve the console.
//!
//! Versioning: `/api/v1/...` is the stable surface. The unprefixed paths the console, the CLI
//! and the 0.x SDKs use are the same routes and stay supported; their error bodies keep the
//! old `"error": "message"` string and gain the new fields alongside it.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::AtomicUsize;
use std::sync::Mutex;
use std::time::Instant;

use serde_json::{json, Map, Value};

/// Who may call a route.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Access {
    /// No token: only that the server is up, and the console's sign-in.
    Public,
    /// Reads counts, trails, settings — never conversation or values.
    Viewer,
    /// Runs things, reads conversations, changes settings.
    Operator,
}

pub(crate) struct Route {
    pub method: &'static str,
    /// Segments; `{id}` matches any one segment.
    pub path: &'static str,
    pub access: Access,
    pub domain: &'static str,
    pub summary: &'static str,
    /// Calls a model or runs tools: limited more tightly.
    pub heavy: bool,
    /// Answers with a `text/event-stream`.
    pub stream: bool,
}

const fn r(method: &'static str, path: &'static str, access: Access, domain: &'static str, summary: &'static str) -> Route {
    Route { method, path, access, domain, summary, heavy: false, stream: false }
}
const fn heavy(method: &'static str, path: &'static str, access: Access, domain: &'static str, summary: &'static str) -> Route {
    Route { method, path, access, domain, summary, heavy: true, stream: false }
}

use Access::{Operator as O, Public as P, Viewer as V};

/// Every route. Order does not matter: a literal segment always beats `{id}`.
pub(crate) const ROUTES: &[Route] = &[
    // system
    r("GET", "/health", P, "system", "Whether the server is up. Says nothing else."),
    r("POST", "/ui/login", P, "system", "Exchange a one-time console sign-in code for a token (console only)."),
    r("GET", "/openapi.json", V, "system", "This API's contract, generated from the route table the gateway enforces."),
    r("GET", "/metrics", V, "system", "Request counts, latency, limits hit, active runs and streams. No bodies, no values."),
    r("POST", "/tokens/rotate", O, "security", "Replace the viewer token, the operator token or both. The old ones stop working at once."),
    r("GET", "/project", V, "system", "Model, tools and policy for this engine. No data."),
    r("GET", "/settings", V, "system", "Every setting: its value, where it came from (project, user or default), its type and help."),
    r("POST", "/settings", O, "system", "Change settings {scope: user|project, values}; null removes a value at that scope. All checked before any is saved."),
    // sessions and runs (Lab)
    r("GET", "/sessions", V, "sessions", "Open sessions: counts and titles, never values."),
    r("POST", "/sessions", O, "sessions", "Create a session (lab or chat), optionally resumed, sealed to an intent, or bound to an agent."),
    r("GET", "/sessions/{id}", V, "sessions", "One session's counts and settings."),
    r("DELETE", "/sessions/{id}", O, "sessions", "Close a session (a saved one stays in History)."),
    heavy("POST", "/sessions/{id}/run", O, "runs", "Run one goal. With \"interactive\": true it returns at once and the run is followed live."),
    heavy("POST", "/sessions/{id}/tool", O, "runs", "Call one tool directly, through the same gate as the agent."),
    r("GET", "/sessions/{id}/live", O, "runs", "The current run: steps, a pending approval, the result (polling)."),
    Route { method: "GET", path: "/sessions/{id}/events", access: O, domain: "runs", summary: "The current run as a server-sent event stream (step, approval, done), resumable with Last-Event-ID.", heavy: false, stream: true },
    r("POST", "/sessions/{id}/approve", O, "runs", "Answer a pending approval: once, for the session, or deny."),
    r("POST", "/sessions/{id}/cancel", O, "runs", "Stop the current run at the next step."),
    r("GET", "/sessions/{id}/messages", O, "sessions", "The conversation as the model saw it: references, never values."),
    r("POST", "/sessions/{id}/rewind", O, "chat", "Take a chat back to before one of the owner's messages (edit and resend, regenerate)."),
    r("POST", "/sessions/{id}/settings", O, "chat", "Instructions, project context and the agent a session runs as."),
    r("GET", "/sessions/{id}/checkpoints", V, "sessions", "File changes this session made, for undo."),
    r("POST", "/sessions/{id}/undo", O, "sessions", "Undo the session's latest file change, if the file still holds what it wrote."),
    r("POST", "/sessions/{id}/redo", O, "sessions", "Redo the change last undone."),
    // privacy and rights
    r("GET", "/sessions/{id}/audit", V, "security", "The session's audit trail."),
    r("GET", "/sessions/{id}/privacy", V, "security", "Privacy counters and a trace per reference. No values."),
    r("GET", "/sessions/{id}/rights", V, "security", "The sealed intent, the rules, every rights passport."),
    r("POST", "/sessions/{id}/intent", O, "security", "Seal the session's intent, once."),
    r("POST", "/sessions/{id}/passports", O, "security", "Issue a value's rights passport, once."),
    r("POST", "/sessions/{id}/revoke", O, "security", "Withdraw every right over one reference."),
    r("POST", "/sessions/{id}/erase", O, "security", "Forget one value for good."),
    r("POST", "/sessions/{id}/reveal", O, "security", "What one reference stands for. Recorded in the audit trail."),
    heavy("POST", "/inspect", O, "security", "The privacy playground: what each destination would be sent for one text."),
    r("GET", "/trails", V, "security", "Saved audit trails."),
    r("GET", "/trails/{id}", V, "security", "One saved trail and its receipt check."),
    // history
    r("GET", "/saved", V, "history", "Sessions sealed to disk (headers and titles)."),
    r("GET", "/history", V, "history", "Every saved session with how it is filed: kind, name, pinned, archived."),
    r("POST", "/history/search", O, "history", "Search names and conversations (as the model saw them). Returns matching lines, so operator only."),
    r("POST", "/history/{id}", O, "history", "Rename, pin or archive a saved session."),
    r("DELETE", "/history/{id}", O, "history", "Delete a saved session for good (its audit trail stays)."),
    r("GET", "/history/{id}/export", O, "history", "A session as Markdown, references not values. Operator only: it is the conversation."),
    // agents
    r("GET", "/agents", V, "agents", "The owner's agents, with the tools each one gets here."),
    r("GET", "/agents/templates", V, "agents", "Ready-to-edit agent templates."),
    r("POST", "/agents", O, "agents", "Create or update an agent; each save keeps the previous version."),
    heavy("POST", "/agents/test", O, "agents", "Run a draft agent on one message in a throwaway session; nothing changes."),
    r("POST", "/agents/import", O, "agents", "Import an exported agent as a new one."),
    r("POST", "/agents/{id}/duplicate", O, "agents", "Copy an agent."),
    r("GET", "/agents/{id}/versions", V, "agents", "An agent's earlier versions."),
    r("POST", "/agents/{id}/restore", O, "agents", "Bring back an earlier version, as a new version."),
    r("GET", "/agents/{id}/export", V, "agents", "An agent to share, with anything secret-looking replaced."),
    r("DELETE", "/agents/{id}", O, "agents", "Delete an agent and its versions."),
    // models
    r("GET", "/models", V, "models", "Providers, which are ready, and the current model."),
    r("POST", "/model", O, "models", "Switch the model new runs use."),
    heavy("POST", "/models/test", O, "models", "Ask a model one fixed question to prove it answers."),
    heavy("POST", "/models/connect", O, "models", "Paste any API key: recognise the provider, pick a model, prove it answers."),
    heavy("POST", "/models/list", O, "models", "The models a provider offers to the stored key."),
    r("POST", "/models/key", O, "models", "Store a provider key in the OS credential store."),
    r("POST", "/models/key/hint", O, "models", "Which provider a key looks like it belongs to (nothing stored)."),
    r("POST", "/models/key/remove", O, "models", "Remove a stored provider key."),
    // project files
    r("POST", "/files/list", V, "files", "List a folder in the project, under the tools' own rules."),
    r("POST", "/files/read", V, "files", "Read a file in the project with secrets masked."),
    r("GET", "/files/index", V, "files", "Every file path in the project, for search."),
    r("GET", "/changes", V, "files", "Uncommitted changes in the project, secrets masked."),
    r("POST", "/files/create", O, "files", "Create a file (with optional content) or a folder. Never overwrites."),
    r("POST", "/files/rename", O, "files", "Rename or move a file or folder inside the project. Never overwrites."),
    r("POST", "/files/copy", O, "files", "Copy a file or folder inside the project. Never overwrites."),
    r("POST", "/files/delete", O, "files", "Move a file or folder to .cipher/trash (reversible)."),
    r("POST", "/files/restore", O, "files", "Put a deleted item back where it was."),
    r("POST", "/files/edit", O, "files", "Open a file for editing: its text with secrets as references, and an edit id."),
    r("POST", "/files/save", O, "files", "Save an edit: references become the real values again. Refuses if the file changed since it was opened."),
    r("POST", "/files/reveal", O, "files", "Show a file or folder in the system's file manager."),
    // terminals: the owner's own shells, in the project
    r("GET", "/terminals", O, "terminals", "The open terminals: shell, folder, running or exit code, recent commands (masked)."),
    r("POST", "/terminals", O, "terminals", "Open a terminal (PowerShell on Windows) in the project or a folder inside it."),
    r("POST", "/terminals/{id}/input", O, "terminals", "Send a line of input. Recorded, masked, in .cipher/activity.log."),
    r("GET", "/terminals/{id}/output", O, "terminals", "Output after ?after=SEQ, waiting up to ?wait=MS for something new. Secrets are masked."),
    Route { method: "GET", path: "/terminals/{id}/events", access: O, domain: "terminals", summary: "Output as server-sent events (output, exit), resumable with Last-Event-ID.", heavy: false, stream: true },
    r("POST", "/terminals/{id}/stop", O, "terminals", "Stop the shell and everything it started."),
    r("DELETE", "/terminals/{id}", O, "terminals", "Stop and forget a terminal."),
    // previews: a project's dev server
    r("GET", "/previews", O, "preview", "Running previews: command, status (starting, ready, not_answering, failed, stopped), address, recent output."),
    r("POST", "/previews", O, "preview", "Start a dev server {command, port?, cwd?} in a terminal; the address is found in its output."),
    r("GET", "/previews/{id}", O, "preview", "One preview's status, address and recent output."),
    r("POST", "/previews/{id}/stop", O, "preview", "Stop the dev server and everything it started."),
    r("DELETE", "/previews/{id}", O, "preview", "Stop and forget a preview."),
    heavy("POST", "/previews/{id}/screenshot", O, "preview", "A PNG of the preview (Edge, headless), as a data URL. This machine's addresses only."),
    // memory: what the owner approved CIPHER to remember here
    r("GET", "/memory", O, "memory", "Memories (sealed with the project's key): text, scope, where they apply, on or off, suggested or written by you."),
    r("POST", "/memory", O, "memory", "Write a memory {text, scope?, spaces?}. Nothing secret can be saved."),
    r("POST", "/memory/{id}", O, "memory", "Edit, switch on (approve a suggestion) or off {text?, enabled?, spaces?}."),
    r("DELETE", "/memory/{id}", O, "memory", "Forget a memory."),
    // workflows and agent teams: one engine
    r("GET", "/workflows", V, "workflows", "Saved workflows and teams, with the engine's limits."),
    r("GET", "/workflows/templates", V, "workflows", "Ready-made workflows: review then fix, a research team, a security gate."),
    r("POST", "/workflows", O, "workflows", "Create or update a workflow {workflow, create?}; steps are agent, parallel, approval and condition."),
    r("DELETE", "/workflows/{id}", O, "workflows", "Delete a workflow (its past runs stay)."),
    heavy("POST", "/workflows/{id}/run", O, "workflows", "Start a run {input}. Each agent step runs as a real session, unattended (only the tools the step allows)."),
    r("GET", "/workflow-runs", O, "workflows", "Runs, newest first: status, each step's status and result (references, never values)."),
    r("GET", "/workflow-runs/{id}", O, "workflows", "One run, with the sessions each step ran in."),
    r("POST", "/workflow-runs/{id}/decide", O, "workflows", "Answer a run waiting at an approval step: continue or stop."),
    r("POST", "/workflow-runs/{id}/cancel", O, "workflows", "Cancel a run, and the agents working for it."),
    // connected apps
    r("GET", "/apps", V, "apps", "Connected apps (MCP servers) and presets."),
    r("POST", "/apps", O, "apps", "Add, toggle or remove a connected app."),
];

impl Route {
    pub(crate) fn key(&self) -> String {
        format!("{} {}", self.method, self.path)
    }
}

pub(crate) enum Lookup {
    Found(&'static Route),
    /// The path exists with other methods.
    WrongMethod(Vec<&'static str>),
    Unknown,
}

/// Find the route for a request path (without the `/api/v1` prefix).
pub(crate) fn find(method: &str, path: &str) -> Lookup {
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let mut best: Option<(&'static Route, usize)> = None;
    let mut methods = Vec::new();
    for route in ROUTES {
        let pat: Vec<&str> = route.path.split('/').filter(|s| !s.is_empty()).collect();
        if pat.len() != segs.len() {
            continue;
        }
        let mut literals = 0;
        let fits = pat.iter().zip(&segs).all(|(p, s)| {
            if p.starts_with('{') {
                !s.is_empty()
            } else {
                literals += 1;
                p == s
            }
        });
        if !fits {
            continue;
        }
        if route.method == method {
            if best.map_or(true, |(_, l)| literals > l) {
                best = Some((route, literals));
            }
        } else if !methods.contains(&route.method) {
            methods.push(route.method);
        }
    }
    match best {
        Some((route, _)) => Lookup::Found(route),
        None if !methods.is_empty() => Lookup::WrongMethod(methods),
        None => Lookup::Unknown,
    }
}

/// `/api/v1/x` → (`/x`, true); `/x` → (`/x`, false).
pub(crate) fn unversion(path: &str) -> (String, bool) {
    match path.strip_prefix("/api/v1") {
        Some(rest) if rest.is_empty() || rest.starts_with('/') => (if rest.is_empty() { "/".into() } else { rest.to_string() }, true),
        _ => (path.to_string(), false),
    }
}

/// The caller's request id if it is sane (1–64 of `[A-Za-z0-9._-]`), else a fresh one.
pub(crate) fn request_id(offered: Option<&str>) -> String {
    match offered {
        Some(id) if !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')) => id.to_string(),
        _ => {
            let mut bytes = [0u8; 8];
            let _ = getrandom::getrandom(&mut bytes);
            format!("req_{}", bytes.iter().map(|b| format!("{b:02x}")).collect::<String>())
        }
    }
}

/// What a status means, for an error that did not say.
fn classify(status: u16) -> (&'static str, &'static str, bool) {
    match status {
        400 | 422 => ("invalid_request", "validation", false),
        401 => ("unauthenticated", "authentication", false),
        403 => ("forbidden", "authorization", false),
        404 => ("not_found", "not_found", false),
        405 => ("method_not_allowed", "validation", false),
        409 => ("conflict", "conflict", false),
        413 => ("payload_too_large", "limits", false),
        415 => ("unsupported_media_type", "validation", false),
        429 => ("rate_limited", "limits", true),
        502 => ("provider_error", "provider", true),
        503 => ("unavailable", "limits", true),
        504 => ("timeout", "provider", true),
        s if s >= 500 => ("internal", "internal", false),
        _ => ("error", "internal", false),
    }
}

/// Take private paths and anything that looks secret out of a message bound for a client.
pub(crate) fn scrub(message: &str, patterns: &[cipher_core::secrets::Custom]) -> String {
    let mut text = message.to_string();
    for var in ["USERPROFILE", "HOME"] {
        if let Ok(home) = std::env::var(var) {
            if home.len() > 3 {
                text = text.replace(&home, "~").replace(&home.replace('\\', "/"), "~");
            }
        }
    }
    let mut vault = cipher_core::vault::Vault::new();
    cipher_core::output::protect_with(&text, &mut vault, patterns).text
}

/// Turn a handler's error into the standard model. `/api/v1` gets `{"error": {...}}`; the
/// unprefixed paths keep `"error": "message"` and get the same fields beside it.
pub(crate) fn envelope(status: u16, body: Value, request_id: &str, v1: bool, patterns: &[cipher_core::secrets::Custom]) -> Value {
    if status < 400 {
        return body;
    }
    let mut body = match body {
        Value::Object(m) => m,
        other => {
            let mut m = Map::new();
            m.insert("error".into(), Value::String(other.to_string()));
            m
        }
    };
    let message = body.get("error").and_then(Value::as_str).map(|m| scrub(m, patterns)).unwrap_or_else(|| "request failed".into());
    let (code, category, retryable) = classify(status);
    let code = body.remove("code").and_then(|c| c.as_str().map(str::to_string)).unwrap_or_else(|| code.into());
    let retryable = body.remove("retryable").and_then(|r| r.as_bool()).unwrap_or(retryable);
    let retry_after = body.remove("retry_after");
    if v1 {
        let mut err = json!({"code": code, "message": message, "category": category, "retryable": retryable, "request_id": request_id});
        if let Some(r) = retry_after {
            err["retry_after"] = r;
        }
        body.insert("error".into(), err);
    } else {
        body.insert("error".into(), Value::String(message));
        body.insert("code".into(), Value::String(code));
        body.insert("category".into(), Value::String(category.into()));
        body.insert("retryable".into(), Value::Bool(retryable));
        body.insert("request_id".into(), Value::String(request_id.into()));
        if let Some(r) = retry_after {
            body.insert("retry_after".into(), r);
        }
    }
    Value::Object(body)
}

/// An error with a specific code.
pub(crate) fn coded(status: u16, code: &str, message: impl Into<String>) -> (u16, Value) {
    (status, json!({"error": message.into(), "code": code}))
}

// ---- limits ---------------------------------------------------------------------------------

struct Bucket {
    tokens: f64,
    last: Instant,
}

/// Token buckets per caller (operator, viewer, the public door) and per weight.
pub(crate) struct Limits {
    buckets: Mutex<HashMap<(&'static str, bool), Bucket>>,
    per_minute: f64,
    heavy_per_minute: f64,
    pub(crate) in_flight: AtomicUsize,
    pub(crate) streams: AtomicUsize,
}

/// Requests handled at once, streams aside. Beyond it the gateway answers 503, retryable.
pub(crate) const MAX_IN_FLIGHT: usize = 64;
pub(crate) const MAX_STREAMS: usize = 16;

impl Limits {
    /// The settings' limits, unless the environment overrides them (`CIPHER_API_RATE`,
    /// `CIPHER_API_HEAVY_RATE`).
    pub(crate) fn new(per_minute: f64, heavy_per_minute: f64) -> Self {
        let per_minute = std::env::var("CIPHER_API_RATE").ok().and_then(|v| v.parse::<f64>().ok()).filter(|v| *v >= 10.0).unwrap_or(per_minute);
        let heavy_per_minute = std::env::var("CIPHER_API_HEAVY_RATE").ok().and_then(|v| v.parse::<f64>().ok()).filter(|v| *v >= 1.0).unwrap_or(heavy_per_minute);
        Self { buckets: Mutex::new(HashMap::new()), per_minute, heavy_per_minute, in_flight: AtomicUsize::new(0), streams: AtomicUsize::new(0) }
    }

    /// Take one request from the caller's bucket, or say how many seconds until one is free.
    pub(crate) fn take(&self, who: &'static str, heavy: bool) -> Result<(), u64> {
        let rate = if heavy { self.heavy_per_minute } else { self.per_minute } / 60.0;
        let capacity = if heavy { (self.heavy_per_minute / 4.0).max(3.0) } else { (self.per_minute / 4.0).max(10.0) };
        let mut buckets = self.buckets.lock().unwrap();
        let now = Instant::now();
        let b = buckets.entry((who, heavy)).or_insert(Bucket { tokens: capacity, last: now });
        b.tokens = (b.tokens + now.duration_since(b.last).as_secs_f64() * rate).min(capacity);
        b.last = now;
        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            Ok(())
        } else {
            Err(((1.0 - b.tokens) / rate).ceil().max(1.0) as u64)
        }
    }
}

// ---- metrics --------------------------------------------------------------------------------

#[derive(Default)]
struct Counts {
    requests: u64,
    errors: u64,
}

pub(crate) struct Metrics {
    started: Instant,
    inner: Mutex<MetricsInner>,
}

#[derive(Default)]
struct MetricsInner {
    requests: u64,
    by_status: BTreeMap<u16, u64>,
    by_route: BTreeMap<String, Counts>,
    latencies: VecDeque<u32>,
    rate_limited: u64,
    overloaded: u64,
    unauthorized: u64,
}

impl Metrics {
    pub(crate) fn new() -> Self {
        Self { started: Instant::now(), inner: Mutex::new(MetricsInner::default()) }
    }

    pub(crate) fn record(&self, route: &str, status: u16, ms: u32) {
        let mut m = self.inner.lock().unwrap();
        m.requests += 1;
        *m.by_status.entry(status).or_default() += 1;
        let c = m.by_route.entry(route.to_string()).or_default();
        c.requests += 1;
        if status >= 400 {
            c.errors += 1;
        }
        match status {
            429 => m.rate_limited += 1,
            503 => m.overloaded += 1,
            401 | 403 => m.unauthorized += 1,
            _ => {}
        }
        if m.latencies.len() == 2000 {
            m.latencies.pop_front();
        }
        m.latencies.push_back(ms);
    }

    pub(crate) fn snapshot(&self) -> Value {
        let m = self.inner.lock().unwrap();
        let mut sorted: Vec<u32> = m.latencies.iter().copied().collect();
        sorted.sort_unstable();
        let pct = |p: f64| -> u32 { if sorted.is_empty() { 0 } else { sorted[((sorted.len() - 1) as f64 * p).round() as usize] } };
        let errors: u64 = m.by_status.iter().filter(|(s, _)| **s >= 400).map(|(_, n)| n).sum();
        json!({
            "uptime_seconds": self.started.elapsed().as_secs(),
            "requests": m.requests,
            "errors": errors,
            "rate_limited": m.rate_limited,
            "overloaded": m.overloaded,
            "unauthorized": m.unauthorized,
            "by_status": m.by_status.iter().map(|(k, v)| (k.to_string(), json!(v))).collect::<Map<String, Value>>(),
            "latency_ms": {"p50": pct(0.5), "p95": pct(0.95), "p99": pct(0.99), "max": sorted.last().copied().unwrap_or(0), "samples": sorted.len()},
            "routes": m.by_route.iter().map(|(k, c)| json!({"route": k, "requests": c.requests, "errors": c.errors})).collect::<Vec<_>>(),
        })
    }
}

/// One line per request on stderr, as JSON, when `CIPHER_API_LOG` is set: what was called and
/// how it went. Never a body, a token or a value.
pub(crate) fn log(request_id: &str, method: &str, route: &str, status: u16, ms: u32) {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    if *ON.get_or_init(|| std::env::var_os("CIPHER_API_LOG").is_some()) {
        let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0);
        eprintln!("{}", json!({"ts": ts as u64, "request_id": request_id, "method": method, "route": route, "status": status, "ms": ms}));
    }
}

// ---- the contract ---------------------------------------------------------------------------

/// The request body each route takes, as JSON Schema. The gateway checks every request against
/// it before the handler runs (types, required fields, allowed values), and the published
/// contract carries the same schemas. Unknown extra fields are allowed: older and newer clients
/// keep working.
pub(crate) fn body_schema(route: &Route) -> Option<Value> {
    let s = |t: &str| json!({"type": t});
    let strs = json!({"type": "array", "items": {"type": "string"}});
    let spaces = json!({"type": "array", "items": {"type": "string", "enum": ["chat", "lab"]}});
    let obj = |props: Value, required: &[&str]| json!({"type": "object", "properties": props, "required": required});
    Some(match (route.method, route.path) {
        ("POST", "/sessions") => obj(json!({"resume": s("string"), "kind": {"type": "string", "enum": ["lab", "chat"]}, "agent": s("string"), "intent": s("object"), "passports": s("array"), "require_passports": s("boolean")}), &[]),
        ("POST", "/sessions/{id}/run") => obj(json!({"goal": s("string"), "interactive": s("boolean"), "approve": strs, "rehydrate": s("boolean"), "crew": s("boolean"),
            "mode": {"type": "string", "enum": ["ask", "auto_edits", "plan"]}, "power": s("boolean"), "attachments": s("array"), "send_images": s("boolean")}), &[]),
        ("POST", "/sessions/{id}/tool") => obj(json!({"tool": s("string"), "arguments": s("object"), "approve": strs, "rehydrate": s("boolean")}), &["tool"]),
        ("POST", "/sessions/{id}/approve") => obj(json!({"approval": s("integer"), "decision": {"type": "string", "enum": ["once", "session", "deny"]}}), &["approval", "decision"]),
        ("POST", "/sessions/{id}/rewind") => obj(json!({"before": s("integer")}), &["before"]),
        ("POST", "/sessions/{id}/settings") => obj(json!({"instructions": {"type": ["string", "null"]}, "context": {"type": "string", "enum": ["", "none", "project"]}, "agent": {"type": ["string", "null"]}}), &[]),
        ("POST", "/sessions/{id}/reveal") | ("POST", "/sessions/{id}/revoke") | ("POST", "/sessions/{id}/erase") => obj(json!({"reference": s("string")}), &["reference"]),
        ("POST", "/settings") => obj(json!({"scope": {"type": "string", "enum": ["user", "project"]}, "values": s("object")}), &["scope", "values"]),
        ("POST", "/tokens/rotate") => obj(json!({"scope": {"type": "string", "enum": ["viewer", "operator", "both"]}}), &[]),
        ("POST", "/history/search") => obj(json!({"q": s("string")}), &["q"]),
        ("POST", "/history/{id}") => obj(json!({"title": {"type": ["string", "null"]}, "pinned": s("boolean"), "archived": s("boolean")}), &[]),
        ("POST", "/agents") | ("POST", "/agents/test") => obj(json!({"profile": s("object"), "create": s("boolean"), "message": s("string"), "space": {"type": "string", "enum": ["chat", "lab"]}}), &["profile"]),
        ("POST", "/agents/{id}/restore") => obj(json!({"version": s("integer")}), &["version"]),
        ("POST", "/model") => obj(json!({"spec": s("string"), "base": {"type": ["string", "null"]}}), &["spec"]),
        ("POST", "/models/connect") => obj(json!({"key": s("string"), "provider": {"type": ["string", "null"]}}), &["key"]),
        ("POST", "/files/list") | ("POST", "/files/read") | ("POST", "/files/edit") | ("POST", "/files/delete") | ("POST", "/files/reveal") => obj(json!({"path": s("string")}), &[]),
        ("POST", "/files/create") => obj(json!({"path": s("string"), "dir": s("boolean"), "content": s("string")}), &["path"]),
        ("POST", "/files/rename") | ("POST", "/files/copy") => obj(json!({"from": s("string"), "to": s("string")}), &["from", "to"]),
        ("POST", "/files/restore") => obj(json!({"trash": s("string")}), &["trash"]),
        ("POST", "/files/save") => obj(json!({"edit": s("string"), "text": s("string"), "force": s("boolean")}), &["edit", "text"]),
        ("POST", "/terminals") => obj(json!({"cwd": {"type": ["string", "null"]}, "shell": {"type": "string", "enum": ["powershell", "pwsh", "cmd"]}}), &[]),
        ("POST", "/terminals/{id}/input") => obj(json!({"data": s("string")}), &["data"]),
        ("POST", "/previews") => obj(json!({"command": s("string"), "port": {"type": ["integer", "null"]}, "cwd": {"type": ["string", "null"]}}), &["command"]),
        ("POST", "/previews/{id}/screenshot") => obj(json!({"path": s("string"), "width": s("integer"), "height": s("integer")}), &[]),
        ("POST", "/workflows") => obj(json!({"workflow": s("object"), "create": s("boolean")}), &["workflow"]),
        ("POST", "/workflows/{id}/run") => obj(json!({"input": s("string")}), &[]),
        ("POST", "/workflow-runs/{id}/decide") => obj(json!({"decision": {"type": "string", "enum": ["continue", "stop"]}}), &["decision"]),
        ("POST", "/memory") => obj(json!({"text": s("string"), "scope": s("string"), "spaces": spaces}), &["text"]),
        ("POST", "/memory/{id}") => obj(json!({"text": s("string"), "enabled": s("boolean"), "spaces": spaces}), &[]),
        _ => return None,
    })
}

fn type_ok(value: &Value, want: &Value) -> bool {
    let one = |t: &str| match t {
        "string" => value.is_string(),
        "boolean" => value.is_boolean(),
        "integer" => value.as_i64().is_some() || value.as_u64().is_some(),
        "number" => value.is_number(),
        "array" => value.is_array(),
        "object" => value.is_object(),
        "null" => value.is_null(),
        _ => true,
    };
    match want {
        Value::String(t) => one(t),
        Value::Array(ts) => ts.iter().filter_map(Value::as_str).any(one),
        _ => true,
    }
}

/// Check a body against the route's schema; the error names the field.
pub(crate) fn validate(route: &Route, body: &Value) -> Result<(), String> {
    let Some(schema) = body_schema(route) else { return Ok(()) };
    let Some(obj) = body.as_object() else { return Err("the body must be a JSON object".into()) };
    for req in schema["required"].as_array().into_iter().flatten().filter_map(Value::as_str) {
        if !obj.contains_key(req) {
            return Err(format!("\"{req}\" is required"));
        }
    }
    for (name, spec) in schema["properties"].as_object().into_iter().flatten() {
        let Some(v) = obj.get(name) else { continue };
        if !type_ok(v, &spec["type"]) {
            return Err(format!("\"{name}\" must be {}", match &spec["type"] { Value::String(t) => format!("a {t}"), Value::Array(ts) => ts.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(" or "), _ => "valid".into() }));
        }
        if let Some(allowed) = spec["enum"].as_array() {
            if !v.is_null() && !allowed.contains(v) {
                return Err(format!("\"{name}\" must be one of {}", allowed.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(", ")));
            }
        }
        if let (Some(items), Some(list)) = (spec.get("items"), v.as_array()) {
            for item in list {
                if !type_ok(item, &items["type"]) || items["enum"].as_array().is_some_and(|e| !e.contains(item)) {
                    return Err(format!("\"{name}\" has an item that is not allowed: {item}"));
                }
            }
        }
    }
    Ok(())
}

/// OpenAPI 3.1, generated from [`ROUTES`] — the same table the gateway enforces.
pub(crate) fn openapi(port: u16) -> Value {
    let mut paths: BTreeMap<&str, Map<String, Value>> = BTreeMap::new();
    for route in ROUTES {
        let params: Vec<Value> = route
            .path
            .split('/')
            .filter(|s| s.starts_with('{'))
            .map(|s| json!({"name": s.trim_matches(|c| c == '{' || c == '}'), "in": "path", "required": true, "schema": {"type": "string"}}))
            .collect();
        let op_id: String = format!("{} {}", route.method.to_lowercase(), route.path)
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|s| !s.is_empty())
            .enumerate()
            .map(|(i, s)| if i == 0 { s.to_string() } else { s[..1].to_uppercase() + &s[1..] })
            .collect();
        let ok = if route.stream {
            json!({"description": "A text/event-stream: `step`, `approval` and `done` events, each with an id to resume from.", "content": {"text/event-stream": {"schema": {"type": "string"}}}})
        } else {
            json!({"description": "OK", "content": {"application/json": {"schema": {"type": "object"}}}})
        };
        let mut op = json!({
            "operationId": op_id,
            "summary": route.summary,
            "tags": [route.domain],
            "x-cipher-scope": format!("{:?}", route.access).to_lowercase(),
            "x-cipher-heavy": route.heavy,
            "parameters": params,
            "responses": {"200": ok, "default": {"$ref": "#/components/responses/Error"}},
        });
        if route.access == Access::Public {
            op["security"] = json!([]);
        }
        if route.method == "POST" {
            let schema = body_schema(route).unwrap_or_else(|| json!({"type": "object"}));
            let required = schema["required"].as_array().is_some_and(|r| !r.is_empty());
            op["requestBody"] = json!({"required": required, "content": {"application/json": {"schema": schema}}});
        }
        paths.entry(route.path).or_default().insert(route.method.to_lowercase(), op);
    }
    json!({
        "openapi": "3.1.0",
        "info": {
            "title": "CIPHER-H local API",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "The engine on this machine. Loopback only; every route but /health and the console sign-in needs a bearer token (viewer reads, operator runs). Values reach clients as references unless the operator asks for them.",
        },
        "servers": [{"url": format!("http://127.0.0.1:{port}/api/v1")}],
        "security": [{"bearer": []}],
        "paths": paths,
        "components": {
            "securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}},
            "schemas": {"Error": {
                "type": "object",
                "required": ["error"],
                "properties": {"error": {
                    "type": "object",
                    "required": ["code", "message", "category", "retryable", "request_id"],
                    "properties": {
                        "code": {"type": "string", "examples": ["invalid_request", "unauthenticated", "forbidden", "not_found", "route_not_found", "conflict", "rate_limited", "provider_error", "internal"]},
                        "message": {"type": "string"},
                        "category": {"type": "string", "enum": ["validation", "authentication", "authorization", "not_found", "conflict", "limits", "provider", "internal"]},
                        "retryable": {"type": "boolean"},
                        "request_id": {"type": "string"},
                        "retry_after": {"type": "integer", "description": "Seconds, for rate_limited and unavailable."},
                    },
                }},
            }},
            "responses": {"Error": {"description": "An error, in the standard model.", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Error"}}}}},
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The contract in the repository (`docs/api/openapi.json`) is the one the code enforces.
    /// After changing a route: `UPDATE_API_DOCS=1 cargo test -p cipher-api published_contract`.
    #[test]
    fn published_contract_matches_the_code() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/api/openapi.json");
        let mut generated = openapi(4000);
        generated["servers"] = json!([{"url": "http://127.0.0.1:{port}/api/v1"}]);
        generated["info"]["version"] = json!("1");
        let text = serde_json::to_string_pretty(&generated).unwrap() + "\n";
        if std::env::var_os("UPDATE_API_DOCS").is_some() {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, &text).unwrap();
        }
        let published = std::fs::read_to_string(&path).unwrap_or_default().replace("\r\n", "\n");
        assert!(published == text, "docs/api/openapi.json is out of date: run UPDATE_API_DOCS=1 cargo test -p cipher-api published_contract");
    }

    #[test]
    fn bodies_are_checked_against_the_route_schema() {
        let route = |m: &str, p: &str| match find(m, p) { Lookup::Found(r) => r, _ => panic!("{m} {p}") };
        let approve = route("POST", "/sessions/x/approve");
        assert!(validate(approve, &json!({"approval": 1, "decision": "once"})).is_ok());
        assert!(validate(approve, &json!({"approval": 1})).unwrap_err().contains("\"decision\" is required"));
        assert!(validate(approve, &json!({"approval": "1", "decision": "once"})).unwrap_err().contains("\"approval\" must be a integer"));
        assert!(validate(approve, &json!({"approval": 1, "decision": "always"})).unwrap_err().contains("must be one of"));
        let memory = route("POST", "/memory");
        assert!(validate(memory, &json!({"text": "x", "spaces": ["chat", "desk"]})).unwrap_err().contains("not allowed"));
        assert!(validate(route("POST", "/sessions"), &json!({"unknown_new_field": 1})).is_ok(), "extra fields are allowed");
        assert!(validate(route("GET", "/sessions"), &json!(null)).is_ok(), "no schema, no check");
    }

    #[test]
    fn literals_beat_parameters_and_methods_are_told_apart() {
        assert!(matches!(find("GET", "/agents/templates"), Lookup::Found(r) if r.path == "/agents/templates"));
        assert!(matches!(find("POST", "/history/search"), Lookup::Found(r) if r.path == "/history/search"));
        assert!(matches!(find("POST", "/history/abc"), Lookup::Found(r) if r.path == "/history/{id}"));
        assert!(matches!(find("PUT", "/sessions"), Lookup::WrongMethod(m) if m.contains(&"GET") && m.contains(&"POST")));
        assert!(matches!(find("GET", "/nope"), Lookup::Unknown));
        assert!(matches!(find("GET", "/sessions/a/b/c"), Lookup::Unknown));
    }

    #[test]
    fn every_route_is_unique_and_documented() {
        let mut seen = std::collections::HashSet::new();
        for r in ROUTES {
            assert!(seen.insert(r.key()), "duplicate route {}", r.key());
            assert!(r.summary.len() > 10, "{} needs a summary", r.key());
            assert!(r.path.starts_with('/'));
        }
        let spec = openapi(1);
        let ops: usize = spec["paths"].as_object().unwrap().values().map(|p| p.as_object().unwrap().len()).sum();
        assert_eq!(ops, ROUTES.len(), "the contract describes every route, once");
    }

    #[test]
    fn conversation_is_operator_only() {
        for (m, p) in [("GET", "/sessions/x/messages"), ("POST", "/history/search"), ("GET", "/history/x/export"), ("GET", "/sessions/x/events"), ("POST", "/sessions/x/reveal")] {
            match find(m, p) {
                Lookup::Found(r) => assert_eq!(r.access, Access::Operator, "{m} {p}"),
                _ => panic!("{m} {p} is not a route"),
            }
        }
    }

    #[test]
    fn versioned_and_legacy_paths_are_the_same_route() {
        assert_eq!(unversion("/api/v1/sessions"), ("/sessions".to_string(), true));
        assert_eq!(unversion("/sessions"), ("/sessions".to_string(), false));
        assert_eq!(unversion("/api/v10/x"), ("/api/v10/x".to_string(), false));
    }

    #[test]
    fn errors_have_one_shape_and_carry_no_secret_or_home_path() {
        std::env::set_var("USERPROFILE", "C:\\Users\\someone");
        let body = json!({"error": "C:\\Users\\someone\\proj\\.env holds sk-live-4f8a2bd91c7e5506"});
        let v1 = envelope(400, body.clone(), "req_1", true, &[]);
        assert_eq!(v1["error"]["code"], "invalid_request");
        assert_eq!(v1["error"]["request_id"], "req_1");
        let msg = v1["error"]["message"].as_str().unwrap();
        assert!(!msg.contains("someone") && !msg.contains("sk-live-4f8a2bd91c7e5506"), "{msg}");
        let legacy = envelope(429, json!({"error": "slow down", "retry_after": 3}), "req_2", false, &[]);
        assert_eq!(legacy["error"], "slow down");
        assert_eq!(legacy["code"], "rate_limited");
        assert_eq!(legacy["retryable"], true);
        assert_eq!(legacy["retry_after"], 3);
        assert_eq!(envelope(200, json!({"ok": true}), "r", true, &[]), json!({"ok": true}));
    }

    #[test]
    fn request_ids_are_kept_only_when_sane() {
        assert_eq!(request_id(Some("client-42.a_b")), "client-42.a_b");
        assert!(request_id(Some("bad id\r\nX-Injected: 1")).starts_with("req_"));
        assert!(request_id(Some(&"x".repeat(65))).starts_with("req_"));
        assert!(request_id(None).starts_with("req_"));
    }

    #[test]
    fn buckets_refuse_a_burst_and_say_when_to_retry() {
        let limits = Limits { buckets: Mutex::new(HashMap::new()), per_minute: 60.0, heavy_per_minute: 6.0, in_flight: AtomicUsize::new(0), streams: AtomicUsize::new(0) };
        let mut ok = 0;
        let mut wait = 0;
        for _ in 0..40 {
            match limits.take("operator", false) {
                Ok(()) => ok += 1,
                Err(w) => wait = w,
            }
        }
        assert_eq!(ok, 15, "a burst of a quarter-minute");
        assert!(wait >= 1);
        assert!(limits.take("viewer", false).is_ok(), "each caller has its own bucket");
        assert!((0..3).all(|_| limits.take("operator", true).is_ok()));
        assert!(limits.take("operator", true).is_err(), "heavy calls have their own, tighter bucket");
    }
}
